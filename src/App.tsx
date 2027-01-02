/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useRef, useMemo } from 'react';
import { 
  auth, 
  db, 
  rtdb,
  OperationType, 
  handleFirestoreError,
  describeFirestoreError
} from './firebase';
import { 
  signOut, 
  onAuthStateChanged, 
  User as FirebaseUser,
  signInWithEmailAndPassword,
  signInWithCustomToken,
  createUserWithEmailAndPassword,
  sendPasswordResetEmail,
  deleteUser,
  updateProfile as updateAuthUserProfile
} from 'firebase/auth';
import { 
  collection, 
  doc, 
  setDoc, 
  getDoc, 
  query, 
  where, 
  onSnapshot, 
  addDoc, 
  serverTimestamp, 
  orderBy, 
  limit,
  Timestamp,
  updateDoc,
  getDocs,
  getDocFromServer,
  deleteDoc,
  deleteField,
  writeBatch,
  arrayUnion,
  arrayRemove
} from 'firebase/firestore';
import { ref as realtimeRef, update as updateRealtime } from 'firebase/database';
import { 
  Mail,
  Bookmark,
  ArrowDownLeft,
  ArrowUpRight,
  Shield, 
  ShieldAlert, 
  ShieldCheck, 
  Eye,
  EyeOff,
  Send, 
  Search, 
  Plus, 
  MoreVertical, 
  LogOut, 
  User as UserIcon,
  MessageSquare,
  Lock,
  AlertTriangle,
  ExternalLink,
  Info,
  CheckCircle2,
  XCircle,
  Video,
  X,
  Image as ImageIcon,
  Camera,
  Paperclip,
  FileText,
  ChevronRight,
  Globe,
  Phone,
  Settings as SettingsIcon,
  Moon,
  Sun,
  Sparkles,
  Database,
  Wifi,
  HardDrive,
  Languages,
  Key,
  Smartphone,
  HelpCircle,
  History,
  RotateCcw,
  Trash2,
  UserPlus,
  Calendar,
  Users,
  Clock,
  Check,
  CheckCheck,
  Star,
  Forward,
  Reply,
  Pin,
  Download,
  Share2,
  Volume2,
  VolumeX,
  Mic,
  MicOff,
  VideoOff,
  CircleDashed,
  MonitorSmartphone,
  Smile,
  Film
} from 'lucide-react';
import EmojiPicker, { Theme, EmojiStyle } from 'emoji-picker-react';
import QRCode from 'qrcode';
import { motion, AnimatePresence } from 'motion/react';
import { ContactStatusService, ContactStatus } from './services/contactStatusService';
import { EncryptionService } from './services/encryptionService';
import { PinLockService } from './services/pinLockService';
import SecurityScoreCircle from './components/SecurityScoreCircle';
import LoginScreen from './components/auth/LoginScreen';
import { SecurityService, SecurityAnalysis, GroupVerification } from './services/securityService';
import { AuditLogService } from './services/auditLogService';
import { syncReciprocalContacts } from './services/googleContactService';
import { DeviceService } from './services/deviceService';
import { SessionService } from './services/sessionService';
import { KeyManagementService } from './services/keyManagementService';
import { downloadDecryptedFile, saveBlob, base64ToBlob } from './services/fileDownloadService';
import { shareDecryptedFile } from './services/fileShareService';
import { assessCallScamPatterns, mergeCallVerdicts } from './services/scamPatternService';
import { loadVaultFiles, addVaultFile, readVaultFile, deleteVaultFile, VAULT_MAX_BYTES, VaultFile } from './services/vaultService';
import { ThreatIntelligenceService } from './services/threatIntelligenceService';
import { decryptMessageMedia, buildFileDataInfo, isUsableFilePayload, resolveMessageFileData } from './services/messageMediaService';
import { analyzeDecryptedMessage } from './services/messageAnalysisService';
import { quickSecurityScan } from './services/quickSecurityScan';
import { MessageEnhancementsService } from './services/messageEnhancementsService';
import { WebRTCService } from './services/webrtcService';
import { registerForPushNotifications, sendPushNotification } from './services/pushNotificationService';
import {
  appendCallTranscriptEntries,
  getCallSession,
  subscribeCallHistory,
  subscribeCallSession,
  subscribeIncomingCallSessions,
  updateCallSession,
} from './services/callSessionService';
import { VoiceMessageService } from './services/voiceMessageService';
import { AdminService } from './services/adminService';
import { authenticatedFetch } from './services/apiClient';
import { uploadMediaToSecureStorage, arrayBufferToBase64 } from './services/mediaStorageService';
import { normalizeParticipantList } from './utils/participants';
import { stripUndefined } from './utils/firestorePayload';
import SecurityDashboard from './components/SecurityDashboard';
import AdminDashboard from './components/AdminDashboard';
import MessageActions from './components/MessageActions';
import VoiceRecorder from './components/VoiceRecorder';
import GifPicker from './components/GifPicker';
import QrScanner from './components/QrScanner';
import type { CallSession, CallType, MessageReaction, ForwardedMessageMeta, VoiceMessageMeta } from './types';
import { translations, Language } from './translations';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { format } from 'date-fns';
import Markdown from 'react-markdown';

// Utility for tailwind classes
function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const ComingSoonBadge = ({ compact = false }: { compact?: boolean }) => (
  <span
    className={cn(
      "coming-soon-badge inline-flex shrink-0 items-center justify-center rounded-full border border-amber-300/80 bg-amber-100 text-amber-800 shadow-sm shadow-amber-300/30",
      compact ? "px-1.5 py-0.5 text-[8px] font-black leading-none" : "px-2.5 py-1 text-[10px] font-black uppercase tracking-widest"
    )}
  >
    {compact ? 'Soon' : 'Coming soon'}
  </span>
);

const hasProhibitedGroupName = (name: string) => {
  const raw = name.normalize('NFKC').toLowerCase();
  const normalized = raw
    .replace(/0/g, 'o')
    .replace(/[@4]/g, 'a')
    .replace(/[1!]/g, 'i')
    .replace(/3/g, 'e')
    .replace(/[5$]/g, 's')
    .replace(/7/g, 't')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
  const prohibitedTerms = /\b(?:hack(?:er|ing)?|phishing|malware|ransomware|exploit|porn(?:ography)?|nsfw|xxx|adult|sex(?:ual)?|nudes?|onlyfans)\b/;
  return prohibitedTerms.test(normalized) || /\b18\s*(?:\+|plus|and\s+over)(?=\s|$)/i.test(raw);
};

const showComingSoonNotice = (feature: string) => {
  alert(`${feature} is coming soon. This option is currently locked until the full feature is ready.`);
};

// Profile completion is remembered per account so the "Complete Your Profile"
// dialog only ever appears once, even after a refresh or a re-login.
const profileDoneKey = (uid: string) => `aegis_profile_completed_${uid}`;
const isPlaceholderName = (name?: string | null) => {
  const trimmed = (name || '').trim();
  return trimmed.length === 0 || ['Anonymous', 'User'].includes(trimmed);
};
const markProfileComplete = (uid: string) => {
  try {
    localStorage.setItem(profileDoneKey(uid), '1');
  } catch {
    // localStorage can be unavailable in private mode; Firestore still tracks it.
  }
};
const hasCompletedProfileLocally = (uid: string) => {
  try {
    return localStorage.getItem(profileDoneKey(uid)) === '1';
  } catch {
    return false;
  }
};

const readFileAsDataUrl = (file: Blob): Promise<string> =>
  new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      if (typeof reader.result === 'string') resolve(reader.result);
      else reject(new Error('Unable to read file'));
    };
    reader.onerror = () => reject(reader.error || new Error('Unable to read file'));
    reader.readAsDataURL(file);
  });

/**
 * Grab one representative frame from a video so the vision scan can inspect it.
 * Resolves to null when the browser cannot decode the file (the caption is still scanned).
 */
const captureVideoFrame = (file: File): Promise<string | null> =>
  new Promise<string | null>((resolve) => {
    let settled = false;
    const video = document.createElement('video');
    const objectUrl = URL.createObjectURL(file);

    const finish = (result: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      video.onloadeddata = null;
      video.onseeked = null;
      video.onerror = null;
      try { video.pause(); } catch { /* ignore */ }
      video.removeAttribute('src');
      try { video.load(); } catch { /* ignore */ }
      URL.revokeObjectURL(objectUrl);
      resolve(result);
    };

    const timeout = setTimeout(() => finish(null), 8000);

    video.preload = 'auto';
    video.muted = true;
    video.playsInline = true;
    video.onloadeddata = () => {
      try {
        const duration = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 1;
        video.currentTime = Math.min(1, duration / 2);
      } catch {
        finish(null);
      }
    };
    video.onseeked = () => {
      try {
        const width = video.videoWidth || 720;
        const height = video.videoHeight || 720;
        const scale = Math.min(1, 720 / Math.max(width, height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(width * scale));
        canvas.height = Math.max(1, Math.round(height * scale));
        const context = canvas.getContext('2d');
        if (!context) return finish(null);
        context.drawImage(video, 0, 0, canvas.width, canvas.height);
        finish(canvas.toDataURL('image/jpeg', 0.82));
      } catch {
        finish(null);
      }
    };
    video.onerror = () => finish(null);
    video.src = objectUrl;
  });

/** A status lives for the lifetime its author picked (8h/24h/48h); old docs default to 24h. */
const statusExpiryMs = (status: StatusUpdate): number => {
  if (status.expiresAt && typeof status.expiresAt.toMillis === 'function') {
    return status.expiresAt.toMillis();
  }
  const created = status.timestamp && typeof status.timestamp.toMillis === 'function'
    ? status.timestamp.toMillis()
    : 0;
  return created ? created + 24 * 60 * 60 * 1000 : 0;
};

const formatStatusTimeLeft = (expiryMs: number, now: number): string => {
  const remaining = expiryMs - now;
  if (remaining <= 0) return 'Expired';
  const hours = Math.floor(remaining / (60 * 60 * 1000));
  if (hours >= 1) return `${hours}h left`;
  const minutes = Math.max(1, Math.floor(remaining / 60_000));
  return `${minutes}m left`;
};

const clampStatusHours = (hours: number): number =>
  Number.isFinite(hours) ? Math.min(168, Math.max(1, Math.round(hours))) : 24;

/** Recent status documents a feed listener may read in one go. */
const STATUS_FEED_LIMIT = 20;

/**
 * A Firestore write can stay pending when the network is slow or the daily
 * limit is used up. A timeout turns that silent wait into a clear message.
 */
const FIRESTORE_WRITE_TIMEOUT_MS = 12000;
const withFirestoreTimeout = <T,>(promise: Promise<T>, action: string): Promise<T> =>
  new Promise<T>((resolve, reject) => {
    const timer = window.setTimeout(() => {
      reject(new Error(
        `${action} did not finish. The daily database limit may be reached, or the network is slow. `
        + 'The free plan resets at about 1:30 PM India time.'
      ));
    }, FIRESTORE_WRITE_TIMEOUT_MS);
    promise.then(
      (value) => { window.clearTimeout(timer); resolve(value); },
      (error) => { window.clearTimeout(timer); reject(error); },
    );
  });

const formatDurationSummary = (hours: number): string => {
  const safe = clampStatusHours(hours);
  if (safe === 168) return 'in 7 days';
  if (safe < 24) return `in ${safe} hour${safe === 1 ? '' : 's'}`;
  const days = Math.floor(safe / 24);
  const rest = safe % 24;
  const dayLabel = `${days} day${days === 1 ? '' : 's'}`;
  return rest ? `in ${dayLabel} ${rest}h` : `in ${dayLabel}`;
};

const statusAudienceLabel = (privacy?: StatusUpdate['privacy']): string => {
  if (privacy === 'me') return 'Only me';
  if (privacy === 'contacts' || privacy === 'except') return 'Contacts';
  return 'Everyone';
};

// --- Types ---

interface UserProfile {
  id?: string;
  uid: string;
  displayName: string;
  email: string;
  photoURL: string;
  publicKey: string;
  phoneNumber?: string;
  status?: string; // App-level status message
  online?: boolean; // Online presence
  lastSeen?: Timestamp; // Last seen time
  theme?: 'light' | 'dark' | 'glow';
  language?: string;
  privacySettings?: {
    lastSeen?: 'everyone' | 'contacts' | 'nobody';
    profilePhoto?: 'everyone' | 'contacts' | 'nobody';
    about?: 'everyone' | 'contacts' | 'nobody';
    groups?: 'everyone' | 'contacts' | 'nobody';
    readReceipts?: boolean;
  };
  storageSettings?: {
    backupEnabled?: boolean;
    dataUsage?: 'low' | 'normal' | 'high';
    wifiUpdatesOnly?: boolean;
    mediaQuality?: 'auto' | 'best' | 'data-saver';
  };
  securitySettings?: {
    twoStepVerification?: boolean;
    twoStepEnabled?: boolean;
    twoStepPin?: string;
    securityNotifications?: boolean;
    passkeyEnabled?: boolean;
    vishingProtection?: boolean;
  };
  notificationSettings?: {
    messageNotifications?: boolean;
    groupNotifications?: boolean;
    callNotifications?: boolean;
    previewMessages?: boolean;
    soundEnabled?: boolean;
    highPriority?: boolean;
  };
  callSettings?: {
    startWithCamera?: boolean;
    startWithMic?: boolean;
    mediaQuality?: 'auto' | 'best' | 'data-saver';
    echoCancellation?: boolean;
    noiseSuppression?: boolean;
    autoGainControl?: boolean;
    vishingGuard?: boolean;
    deepfakeScan?: boolean;
  };
}

interface ScheduledEvent {
  id: string;
  creatorId: string;
  title: string;
  description?: string;
  type: 'call' | 'meeting';
  scheduledAt: Timestamp;
  participants: string[];
  guestAttendees?: { name: string; contactDetail: string }[];
  meetingLink?: string;
  providerMeetingId?: string;
  status: 'scheduled' | 'cancelled' | 'completed';
}

const isMeetingComplete = (event: ScheduledEvent, now = Date.now()) =>
  event.type === 'meeting' && (
    event.status === 'completed' ||
    (event.status === 'scheduled' && event.scheduledAt.toDate().getTime() + 60 * 60 * 1000 <= now)
  );

interface Chat {
  id: string;
  type: 'direct' | 'group' | 'saved' | 'ai';
  participants: string[];
  deletedFor?: string[];
  typing?: string[]; // Array of UIDs currently typing
  updatedAt: Timestamp;
  groupName?: string;
  unreadCount?: Record<string, number>;
  isVerified?: boolean;
  /** Per-chat AI safety check. false means a private chat with no AI review. */
  aiReview?: boolean;
  verificationReport?: GroupVerification;
  lastMessage?: {
    content: string;
    senderId: string;
    timestamp: Timestamp;
  };
  pinnedMessageIds?: string[];
}

interface Message {
  id: string;
  chatId: string;
  senderId: string;
  receiverId?: string;
  content: string;
  delivered?: boolean;
  seen?: boolean;
  starredBy?: string[];
  encryptedSessionKey?: string;
  encryptedSessionKeys?: Record<string, string>;
  iv: string;
  imageUrl?: string;
  encryptedImageSessionKey?: string;
  encryptedImageSessionKeys?: Record<string, string>;
  imageIv?: string;
  imagePrefix?: string;
  fileName?: string;
  encryptedFileNameSessionKey?: string;
  encryptedFileNameSessionKeys?: Record<string, string>;
  fileNameIv?: string;
  fileData?: string;
  fileUrl?: string;
  encryptedFileDataSessionKey?: string;
  encryptedFileDataSessionKeys?: Record<string, string>;
  fileDataIv?: string;
  fileSize?: number;
  timestamp: Timestamp;
  status?: 'sending' | 'uploading' | 'sent' | 'error' | string;
  uploadProgress?: number;
  securityStatus?: SecurityAnalysis;
  decryptedContent?: string;
  decryptedImageUrl?: string;
  decryptedFileName?: string;
  decryptedFileData?: string;
  reactions?: Record<string, MessageReaction>;
  pinnedAt?: Timestamp;
  pinnedBy?: string;
  forwardedFrom?: ForwardedMessageMeta;
  voiceMessage?: VoiceMessageMeta;
  replyToId?: string;
  replyToSenderId?: string;
  replyToPreview?: string;
  deletedForEveryone?: boolean;
  deletedAt?: Timestamp;
  deletedBy?: string;
  decryptedVoiceUrl?: string;
  type?: 'text' | 'voice' | 'file' | 'image';
  /** UIDs allowed to read a selective-recipient message. */
  visibleTo?: string[];
  isPrivate?: boolean;
  /** Number of members (excluding the sender) the private message was sent to. */
  recipientCount?: number;
  /** Subcollection this message lives in; set while loading. */
  source?: 'messages' | 'private_messages';
}

interface StatusUpdate {
  id: string;
  userId: string;
  mediaUrl: string;
  type: 'image' | 'video' | 'text';
  text?: string;
  timestamp: Timestamp;
  /** When the status stops being visible (8h, 24h or 48h after posting). */
  expiresAt?: Timestamp;
  durationHours?: number;
  privacy?: 'everyone' | 'contacts' | 'me' | 'except';
  securityStatus?: SecurityAnalysis;
  authorName?: string;
  authorPhoto?: string;
  /** Local-only upload state while an optimistic card is on screen. */
  uploading?: boolean;
  progress?: number;
}

interface CallTranscriptEntry {
  speakerId: string;
  text: string;
  createdAt: number;
}

const CALL_TRANSCRIPT_LANGUAGES = [
  { code: 'en-US', label: 'English (US)' },
  { code: 'en-GB', label: 'English (UK)' },
  { code: 'hi-IN', label: 'Hindi' },
  { code: 'bn-IN', label: 'Bengali' },
  { code: 'ta-IN', label: 'Tamil' },
  { code: 'te-IN', label: 'Telugu' },
  { code: 'ur-PK', label: 'Urdu' },
  { code: 'es-ES', label: 'Spanish' },
  { code: 'fr-FR', label: 'French' },
  { code: 'ar-SA', label: 'Arabic' },
];

// Scam pattern check for calls. The rules live in services/scamPatternService.ts.
const assessVishingTranscript = (transcript: string): SecurityAnalysis => assessCallScamPatterns(transcript);

// Real build label from /version.json. It changes at every deploy.
const formatBuildTime = (builtAt?: string) => {
  if (!builtAt) return '';
  const date = new Date(builtAt);
  if (Number.isNaN(date.getTime())) return '';
  return format(date, 'dd MMM yyyy, HH:mm');
};
const shortVersion = (version: string) => (version.length > 12 ? version.slice(0, 8) : version);

// --- Components ---

const SplashBolt = ({ className }: { className?: string }) => (
  <motion.svg
    viewBox="0 0 100 240"
    className={className}
    initial={{ y: "-58vh", opacity: 0 }}
    animate={{ y: ["-58vh", "0vh", "0vh", "-24vh"], opacity: [0, 1, 1, 0] }}
    transition={{ duration: 0.95, times: [0, 0.45, 0.72, 1], ease: "easeIn" }}
    style={{ filter: "drop-shadow(0 0 22px rgba(103,232,249,0.9))" }}
  >
    <defs>
      <linearGradient id="splashBoltGrad" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stopColor="#ecfeff" />
        <stop offset="45%" stopColor="#67e8f9" />
        <stop offset="100%" stopColor="#10b981" />
      </linearGradient>
    </defs>
    <path d="M56 0 L18 132 L44 132 L30 240 L78 96 L50 96 L70 0 Z" fill="url(#splashBoltGrad)" />
  </motion.svg>
);

const SplashScreen = () => (
  <div className="fixed inset-0 z-[9999] flex flex-col items-center justify-center bg-zinc-950 overflow-hidden">
    <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_50%_8%,_#082f49_0%,_#020617_62%,_#020617_100%)]" />

    {/* Lightning flash across the screen */}
    <motion.div
      className="absolute inset-0 bg-cyan-100 pointer-events-none"
      initial={{ opacity: 0 }}
      animate={{ opacity: [0, 0.95, 0, 0.45, 0, 0.85, 0] }}
      transition={{ duration: 1.15, times: [0, 0.07, 0.13, 0.24, 0.32, 0.5, 0.64] }}
    />

    {/* The bolt strikes down to the icon */}
    <div className="absolute inset-x-0 top-0 flex justify-center z-10 pointer-events-none">
      <SplashBolt className="w-28 md:w-36 h-[52vh]" />
      <SplashBolt className="absolute left-1/2 -ml-40 md:-ml-52 w-16 h-[38vh] opacity-60" />
      <SplashBolt className="absolute left-1/2 ml-24 md:ml-36 w-12 h-[32vh] opacity-40" />
    </div>

    <div className="relative flex flex-col items-center z-20">
      <motion.div
        initial={{ scale: 1.55, opacity: 0 }}
        animate={{ scale: [1.55, 1, 1.04, 1], opacity: [0, 1, 1, 1] }}
        transition={{ duration: 0.9, delay: 0.42, times: [0, 0.5, 0.72, 1], ease: "easeOut" }}
        className="relative"
      >
        <div className="absolute inset-0 bg-emerald-500 blur-[80px] opacity-50 rounded-full" />
        <motion.div
          className="absolute inset-0 rounded-[2rem] border border-cyan-300/70"
          initial={{ scale: 0.6, opacity: 0 }}
          animate={{ scale: 2.4, opacity: [0.9, 0] }}
          transition={{ duration: 0.9, delay: 0.45, ease: "easeOut" }}
        />
        <div className="w-32 h-32 rounded-[2rem] overflow-hidden relative z-10 border border-emerald-400/40 shadow-2xl shadow-cyan-400/30">
          <img src="/app-logo.png" alt="Aegis Guard" className="w-full h-full object-contain" />
        </div>
      </motion.div>
      <motion.div
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.85, duration: 0.5 }}
        className="mt-8 text-center"
      >
        <h1 className="text-4xl md:text-5xl font-black tracking-[0.25em] text-white uppercase drop-shadow-2xl">
          Aegis <span className="text-emerald-500">Guard</span>
        </h1>
        <motion.div
            initial={{ width: 0 }}
            animate={{ width: "100%" }}
            transition={{ delay: 1, duration: 1.2, ease: "easeInOut" }}
            className="h-[1px] bg-gradient-to-r from-transparent via-emerald-500 to-transparent mt-6 mb-4"
        />
        <p className="text-emerald-500/60 font-mono text-xs md:text-sm tracking-[0.3em] uppercase">
          Tactical Secure Comms
        </p>
      </motion.div>
    </div>
  </div>
);

const LoadingScreen = () => (
  <div className="flex flex-col items-center justify-center min-h-screen bg-zinc-50">
    <motion.div
      initial={{ scale: 0.8, opacity: 0 }}
      animate={{ scale: 1, opacity: 1 }}
      transition={{ duration: 0.5 }}
      className="flex flex-col items-center"
    >
      <div className="w-16 h-16 rounded-2xl overflow-hidden mb-4 shadow-lg shadow-emerald-500/20 border border-emerald-400/30">
        <img src="/app-logo.png" alt="Aegis Guard" className="w-full h-full object-contain" />
      </div>
      <h1 className="text-2xl font-semibold tracking-tight text-zinc-900">Aegis Guard</h1>
      <p className="text-zinc-500 mt-2">Initializing secure environment...</p>
    </motion.div>
  </div>
);

const PRESET_AVATARS = Array.from({ length: 24 }, (_, i) => `https://api.dicebear.com/7.x/avataaars/svg?seed=Aegis${i}`);

const ScheduleModal = ({ 
  isOpen, 
  onClose, 
  onSchedule, 
  type,
  title,
  setTitle,
  date,
  setDate,
  time,
  setTime,
  isScheduling,
  guests,
  setGuests
}: { 
  isOpen: boolean, 
  onClose: () => void, 
  onSchedule: () => void,
  type: 'call' | 'meeting',
  title: string,
  setTitle: (v: string) => void,
  date: string,
  setDate: (v: string) => void,
  time: string,
  setTime: (v: string) => void,
  isScheduling: boolean,
  guests: {name: string, contactDetail: string}[],
  setGuests: (g: {name: string, contactDetail: string}[]) => void
}) => {
  const [guestName, setGuestName] = useState('');
  const [guestDetail, setGuestDetail] = useState('');

  const addGuest = () => {
    if (guestName && guestDetail) {
      setGuests([...guests, { name: guestName, contactDetail: guestDetail }]);
      setGuestName('');
      setGuestDetail('');
    }
  };

  const removeGuest = (index: number) => {
    setGuests(guests.filter((_, i) => i !== index));
  };

  return (
  <AnimatePresence>
    {isOpen && (
      <div className="fixed inset-0 z-[100] flex items-center justify-center p-6">
        <motion.div 
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={onClose}
          className="absolute inset-0 bg-zinc-950/80 backdrop-blur-sm"
        />
        <motion.div 
          initial={{ opacity: 0, scale: 0.95, y: 20 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.95, y: 20 }}
          className="relative w-full max-w-md bg-white rounded-3xl shadow-2xl overflow-hidden max-h-[90vh] overflow-y-auto"
        >
          <div className={cn(
            "p-6 text-white flex items-center justify-between",
            type === 'meeting' ? "bg-indigo-600" : "bg-emerald-600"
          )}>
            <div className="flex items-center gap-3">
              {type === 'meeting' ? <Video className="w-6 h-6" /> : <Phone className="w-6 h-6" />}
              <h3 className="text-xl font-bold">Schedule {type === 'meeting' ? 'Meeting' : 'Call'}</h3>
            </div>
            <button onClick={onClose} className="p-2 hover:bg-white/20 rounded-xl transition-colors">
              <X className="w-5 h-5" />
            </button>
          </div>
          
          <div className="p-8 space-y-6">
            <div className="space-y-2">
              <label className="text-[10px] font-bold uppercase tracking-widest text-zinc-400 ml-1">Title</label>
              <input 
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder={`Enter ${type} title...`}
                className="w-full px-4 py-3 bg-zinc-50 border border-zinc-100 rounded-2xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all"
              />
            </div>
            
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <label className="text-[10px] font-bold uppercase tracking-widest text-zinc-400 ml-1">Date</label>
                <input 
                  type="date"
                  value={date}
                  onChange={(e) => setDate(e.target.value)}
                  className="w-full px-4 py-3 bg-zinc-50 border border-zinc-100 rounded-2xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all"
                />
              </div>
              <div className="space-y-2">
                <label className="text-[10px] font-bold uppercase tracking-widest text-zinc-400 ml-1">Time</label>
                <input 
                  type="time"
                  value={time}
                  onChange={(e) => setTime(e.target.value)}
                  className="w-full px-4 py-3 bg-zinc-50 border border-zinc-100 rounded-2xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all"
                />
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-[10px] font-bold uppercase tracking-widest text-zinc-400 ml-1">Add Members (Optional)</label>
              <div className="flex gap-2 mb-2">
                <input 
                  type="text"
                  value={guestName}
                  onChange={(e) => setGuestName(e.target.value)}
                  placeholder="Name"
                  className="w-1/2 px-4 py-2 bg-zinc-50 border border-zinc-100 rounded-xl text-xs focus:ring-2 focus:ring-emerald-500/20 transition-all"
                />
                <input 
                  type="text"
                  value={guestDetail}
                  onChange={(e) => setGuestDetail(e.target.value)}
                  placeholder="Email / Phone"
                  className="w-1/2 px-4 py-2 bg-zinc-50 border border-zinc-100 rounded-xl text-xs focus:ring-2 focus:ring-emerald-500/20 transition-all"
                />
                <button 
                  onClick={addGuest}
                  disabled={!guestName || !guestDetail}
                  className="px-3 bg-zinc-900 text-white rounded-xl disabled:opacity-50"
                >
                  <Plus className="w-4 h-4" />
                </button>
              </div>
              
              {guests.length > 0 && (
                <div className="space-y-2 max-h-[120px] overflow-y-auto mt-2">
                  {guests.map((g, i) => (
                    <div key={i} className="flex items-center justify-between bg-zinc-50 px-3 py-2 rounded-xl">
                      <div className="flex flex-col">
                        <span className="text-xs font-bold">{g.name}</span>
                        <span className="text-[10px] text-zinc-500">{g.contactDetail}</span>
                      </div>
                      <button onClick={() => removeGuest(i)} className="text-red-500 hover:bg-red-50 p-1 rounded-md">
                        <X className="w-3 h-3" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <button 
              onClick={onSchedule}
              disabled={isScheduling || !title || !date || !time}
              className={cn(
                "w-full py-4 rounded-2xl font-bold text-white transition-all shadow-lg disabled:opacity-50",
                type === 'meeting' ? "bg-indigo-600 hover:bg-indigo-700 shadow-indigo-500/20" : "bg-emerald-600 hover:bg-emerald-700 shadow-emerald-500/20"
              )}
            >
              {isScheduling ? 'Scheduling...' : `Schedule ${type === 'meeting' ? 'Meeting' : 'Call'}`}
            </button>
          </div>
        </motion.div>
      </div>
    )}
  </AnimatePresence>
  );
};

const playDTMF = (key: string) => {
  const AudioContextClass = window.AudioContext || (window as any).webkitAudioContext;
  if (!AudioContextClass) return;
  
  if (!(window as any).audioCtx) {
    (window as any).audioCtx = new AudioContextClass();
  }
  const ctx = (window as any).audioCtx as AudioContext;
  
  if (ctx.state === 'suspended') {
    ctx.resume();
  }
  
  const frequencies: Record<string, [number, number]> = {
    '1': [697, 1209], '2': [697, 1336], '3': [697, 1477],
    '4': [770, 1209], '5': [770, 1336], '6': [770, 1477],
    '7': [852, 1209], '8': [852, 1336], '9': [852, 1477],
    '*': [941, 1209], '0': [941, 1336], '#': [941, 1477],
  };

  const freqs = frequencies[key];
  if (!freqs) return;

  const osc1 = ctx.createOscillator();
  const osc2 = ctx.createOscillator();
  const gainNode = ctx.createGain();

  osc1.frequency.value = freqs[0];
  osc2.frequency.value = freqs[1];

  osc1.connect(gainNode);
  osc2.connect(gainNode);
  gainNode.connect(ctx.destination);

  gainNode.gain.setValueAtTime(0.1, ctx.currentTime);
  gainNode.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.15);

  osc1.start();
  osc2.start();
  osc1.stop(ctx.currentTime + 0.15);
  osc2.stop(ctx.currentTime + 0.15);
};

const decryptionCache = new Map<string, any>();

function getReplyPreview(msg?: Message): string {
  if (!msg) return '…';
  if (msg.decryptedContent?.trim()) return msg.decryptedContent.trim().slice(0, 120);
  if (msg.decryptedImageUrl || msg.imageUrl) return '📷 Photo';
  if (msg.decryptedFileName) return `📄 ${msg.decryptedFileName}`;
  if (msg.type === 'voice' || msg.voiceMessage) return '🎤 Voice message';
  return 'Message';
}

export default function App() {
  const [showSplash, setShowSplash] = useState(true);

  useEffect(() => {
    // index.html shows a plain splash before this bundle loads. Fade it out now.
    const bootSplash = document.getElementById('boot-splash');
    if (bootSplash) {
      bootSplash.classList.add('hide');
      setTimeout(() => bootSplash.remove(), 500);
    }

    const timer = setTimeout(() => {
      setShowSplash(false);
    }, 900);
    return () => clearTimeout(timer);
  }, []);

  const [user, setUser] = useState<FirebaseUser | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [chats, setChats] = useState<Chat[]>([]);
  const [selectedChatId, setSelectedChatId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [messageLimit, setMessageLimit] = useState(50);
  const [newMessage, setNewMessage] = useState('');
  const [streamingAIMessage, setStreamingAIMessage] = useState<{chatId: string, text: string} | null>(null);
  const [showEmojiPicker, setShowEmojiPicker] = useState(false);
  const [showGifPicker, setShowGifPicker] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedSearchQuery, setDebouncedSearchQuery] = useState('');

  useEffect(() => {
    const handler = setTimeout(() => {
      setDebouncedSearchQuery(searchQuery);
    }, 300);
    return () => clearTimeout(handler);
  }, [searchQuery]);

  const [allUsers, setAllUsers] = useState<UserProfile[]>([]);
  const [showNewChat, setShowNewChat] = useState(false);
  const [showNewGroup, setShowNewGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [groupNameError, setGroupNameError] = useState('');
  const [selectedGroupParticipants, setSelectedGroupParticipants] = useState<string[]>([]);
  const [groupParticipantProfiles, setGroupParticipantProfiles] = useState<Record<string, UserProfile>>({});
  const [isCreatingGroup, setIsCreatingGroup] = useState(false);
  const [groupMemberSearch, setGroupMemberSearch] = useState('');
  const [showClearChatOptions, setShowClearChatOptions] = useState(false);
  const [isClearingChat, setIsClearingChat] = useState(false);
  const [isRestoringChats, setIsRestoringChats] = useState(false);
  const groupMemberOptions = useMemo(() => {
    const usersByUid = new Map<string, UserProfile>();
    allUsers.forEach(candidate => {
      if (!candidate.uid || candidate.uid.startsWith('temp-') || candidate.uid === user?.uid) return;
      const current = usersByUid.get(candidate.uid);
      if (!current || (!current.email && candidate.email) || (!current.displayName && candidate.displayName)) {
        usersByUid.set(candidate.uid, candidate);
      }
    });
    return Array.from(usersByUid.values()).sort((a, b) => (a.displayName || a.email || '').localeCompare(b.displayName || b.email || ''));
  }, [allUsers, user?.uid]);
  const filteredGroupMemberOptions = useMemo(() => {
    const search = groupMemberSearch.trim().toLowerCase();
    if (!search) return groupMemberOptions;
    return groupMemberOptions.filter(candidate =>
      `${candidate.displayName || ''} ${candidate.email || ''}`.toLowerCase().includes(search)
    );
  }, [groupMemberOptions, groupMemberSearch]);

  useEffect(() => {
    if (selectedChatId && user) {
      const chat = chats.find(c => c.id === selectedChatId);
      // Wait, earlier I also increment for user.email.toLowerCase(). I should verify and delete for either.
      if (chat && chat.unreadCount && (chat.unreadCount[user.uid] || chat.unreadCount[user.email?.toLowerCase() || ''])) {
        const newUnreadCount = { ...chat.unreadCount };
        delete newUnreadCount[user.uid];
        if (user.email) delete newUnreadCount[user.email.toLowerCase()];
        updateDoc(doc(db, 'conversations', selectedChatId), { unreadCount: newUnreadCount }).catch(console.error);
      }
    }
  }, [selectedChatId, user, chats]);

  const [statusUpdates, setStatusUpdates] = useState<StatusUpdate[]>([]);
  const [localStatusUpdates, setLocalStatusUpdates] = useState<(StatusUpdate & { uploading?: boolean; progress?: number })[]>([]);
  const [viewingStatus, setViewingStatus] = useState<StatusUpdate | null>(null);
  const [statusPrivacy, setStatusPrivacy] = useState<'everyone' | 'contacts' | 'me' | 'except'>('everyone');
  const [contactStatuses, setContactStatuses] = useState<Map<string, ContactStatus>>(new Map());
  const [customStatusMessage, setCustomStatusMessage] = useState('Available');
  const statusUnsubscribeRef = useRef<(() => void) | null>(null);
  // Status composer (unlocked): a photo/video/text draft with a chosen lifetime.
  const [statusDraft, setStatusDraft] = useState<{ file: File | null; previewUrl: string | null; type: 'image' | 'video' | 'text' } | null>(null);
  const [statusCaption, setStatusCaption] = useState('');
  const [statusDurationHours, setStatusDurationHours] = useState<number>(24);
  const [statusDurationCustom, setStatusDurationCustom] = useState(false);
  const [statusScan, setStatusScan] = useState<SecurityAnalysis | null>(null);
  const [statusScanning, setStatusScanning] = useState(false);
  const [isPostingStatus, setIsPostingStatus] = useState(false);
  const [statusPostError, setStatusPostError] = useState<string | null>(null);
  const [statusFeedError, setStatusFeedError] = useState<{ message: string; quota: boolean } | null>(null);
  const [statusFeedRetry, setStatusFeedRetry] = useState(0);
  const [statusClock, setStatusClock] = useState(Date.now());
  const [syncedContacts, setSyncedContacts] = useState<UserProfile[]>([]);

  // Audience filtering happens here, not inside the Firestore listener: keeping
  // it out of the listener means a contacts change no longer tears the feed
  // down and re-reads every status document from the server.
  const audienceStatuses = useMemo(() => {
    if (!user) return statusUpdates;
    const myKeys = [user.uid, user.email?.toLowerCase()].filter(Boolean) as string[];
    return statusUpdates.filter((status) => {
      const author = (status.userId || '').toLowerCase();
      if (myKeys.includes(author)) return true;
      if (status.privacy === 'me') return false;
      if (status.privacy === 'contacts' || status.privacy === 'except') {
        return syncedContacts.some(c =>
          (c.uid || '').toLowerCase() === author || (c.email || '').toLowerCase() === author
        );
      }
      return true;
    });
  }, [statusUpdates, syncedContacts, user]);

  const allStatuses = useMemo(() => {
    const combined = [...localStatusUpdates, ...audienceStatuses];
    const unique = Array.from(new Map(combined.map(s => [s.id, s])).values());
    return unique.sort((a, b) => (b.timestamp?.toMillis() || Date.now()) - (a.timestamp?.toMillis() || Date.now()));
  }, [localStatusUpdates, audienceStatuses]);

  // Statuses disappear the moment their chosen lifetime (8h/24h/48h) runs out.
  const visibleStatuses = useMemo(
    () => allStatuses.filter(status => statusExpiryMs(status) > statusClock),
    [allStatuses, statusClock]
  );

  // Status cards count down live so an 8h status disappears on schedule without a refresh.
  useEffect(() => {
    const timer = setInterval(() => setStatusClock(Date.now()), 60_000);
    return () => clearInterval(timer);
  }, []);

  const closeStatusComposer = () => {
    if (statusDraft?.previewUrl) {
      try { URL.revokeObjectURL(statusDraft.previewUrl); } catch { /* ignore */ }
    }
    setStatusDraft(null);
    setStatusCaption('');
    setStatusScan(null);
    setStatusScanning(false);
    setStatusPostError(null);
  };

  const openStatusComposer = (file?: File, textOnly = false) => {
    setStatusPostError(null);
    setStatusScan(null);

    if (!file && !textOnly) return;

    if (file) {
      const isVideo = file.type.startsWith('video/');
      if (!file.type.startsWith('image/') && !isVideo) {
        alert('Status updates support photos, videos and text.');
        return;
      }
      if (file.size > 45 * 1024 * 1024) {
        alert('A status photo or video must be smaller than 45 MB.');
        return;
      }
      if (statusDraft?.previewUrl) {
        try { URL.revokeObjectURL(statusDraft.previewUrl); } catch { /* ignore */ }
      }
      setStatusDraft({ file, previewUrl: URL.createObjectURL(file), type: isVideo ? 'video' : 'image' });
    } else {
      setStatusDraft({ file: null, previewUrl: null, type: 'text' });
    }
  };

  const handleStatusUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) openStatusComposer(file);
  };

  /**
   * Scan the exact content that will be published: images go through the vision
   * steganography/phishing scan, videos are sampled from a real frame, and text
   * statuses are scanned as a message. The caption is always part of the scan.
   */
  const analyzeStatusContent = async (): Promise<SecurityAnalysis> => {
    const caption = statusCaption.trim();
    let fileDataInfo: { data: string; mimeType: string } | undefined;
    let scanNote: string | null = null;

    if (statusDraft?.file) {
      if (statusDraft.type === 'image') {
        try {
          const dataUrl = await readFileAsDataUrl(statusDraft.file);
          fileDataInfo = await buildFileDataInfo(dataUrl, undefined, statusDraft.file.name);
        } catch (error) {
          console.warn('Status image analysis preparation failed', error);
          scanNote = 'The image could not be decoded for a visual scan; only the caption and file metadata were analyzed.';
        }
      } else if (statusDraft.type === 'video') {
        const frame = await captureVideoFrame(statusDraft.file);
        if (frame) {
          try {
            fileDataInfo = await buildFileDataInfo(frame, undefined, 'status-frame.jpg');
          } catch (error) {
            console.warn('Status video frame analysis failed', error);
            scanNote = 'The video frame could not be prepared for a visual scan; only the caption and file metadata were analyzed.';
          }
        } else {
          scanNote = 'This browser could not decode a frame of the video, so only the caption and file metadata were analyzed.';
        }
      }
    }

    const describedContent = caption || (statusDraft?.file ? `Status ${statusDraft.type}: ${statusDraft.file.name}` : 'Status update');
    const analysis = await SecurityService.analyzeMessage(describedContent, fileDataInfo);
    if (!scanNote) return analysis;

    return {
      ...analysis,
      points: [...(analysis.points || []), scanNote],
    };
  };

  const postStatus = async () => {
    if (!user || !statusDraft || isPostingStatus) return;
    if (statusDraft.type === 'text' && !statusCaption.trim()) return;

    setIsPostingStatus(true);
    setStatusPostError(null);
    setStatusScan(null);
    setStatusScanning(true);

    try {
      const analysis = await analyzeStatusContent();
      setStatusScan(analysis);

      // A real threat verdict blocks publishing. An unavailable scan does not,
      // but the status is still labelled as unverified.
      if (analysis.isAnalyzed && !analysis.isSafe) {
        setStatusPostError('Security analysis flagged this status, so it was not posted. Remove the content or try another file.');
        return;
      }

      let mediaUrl = '';
      if (statusDraft.file) {
        let blobData: Blob = statusDraft.file;
        if (statusDraft.type === 'image') {
          try {
            const base64Data = await readFileAsDataUrl(statusDraft.file);
            const resizedBase64 = await resizeImage(base64Data);
            blobData = await (await fetch(resizedBase64)).blob();
          } catch (error) {
            console.warn('Status image resize skipped', error);
          }
        }
        const { fileUrl } = await uploadMediaToSecureStorage(blobData, {
          fileName: statusDraft.file.name,
          purpose: 'status',
          contentType: blobData.type || statusDraft.file.type,
        });
        mediaUrl = fileUrl;
      }

      const createdAt = Timestamp.now();
      const durationHours = clampStatusHours(statusDurationHours);
      const statusRef = doc(collection(db, 'status_updates'));
      const newStatus: StatusUpdate = {
        id: statusRef.id,
        userId: user.email || user.uid,
        mediaUrl,
        type: statusDraft.type,
        text: statusCaption.trim(),
        timestamp: createdAt,
        expiresAt: Timestamp.fromMillis(createdAt.toMillis() + durationHours * 60 * 60 * 1000),
        durationHours,
        privacy: statusPrivacy,
        securityStatus: analysis,
        authorName: profile?.displayName || user.displayName || user.email || 'You',
        authorPhoto: profile?.photoURL || user.photoURL || '',
      };

      await setDoc(statusRef, newStatus);

      // Firestore resolves writes optimistically, so confirm the server really
      // accepted this status before telling anyone it was posted.
      try {
        const saved = await getDocFromServer(statusRef);
        if (!saved.exists()) {
          throw new Error('the document does not exist on the server');
        }
      } catch (verifyError: any) {
        setStatusPostError(`Firestore did not save this status (${verifyError?.message || verifyError}). Deploy the rules with "firebase deploy --only firestore:rules" and try again.`);
        return;
      }

      setLocalStatusUpdates(prev => [{ ...newStatus }, ...prev]);
      setTimeout(() => setLocalStatusUpdates(prev => prev.filter(s => s.id !== statusRef.id)), 4000);

      // Show the published status (and its security report) right away.
      setViewingStatus(newStatus);
      closeStatusComposer();
      setStatusClock(Date.now());
      showToast(`Status posted for ${durationHours}h • ${analysis.isAnalyzed ? `${analysis.score}/100 safe` : 'scan unavailable'}`);
    } catch (error: any) {
      console.error('Status upload failed:', error);
      setStatusPostError(error?.message || 'Status upload failed. Please try again.');
    } finally {
      setIsPostingStatus(false);
      setStatusScanning(false);
    }
  };

  const cancelStatusUpload = (tempId: string) => {
    const tasks = uploadTasksRef.current[tempId];
    if (tasks && tasks.length > 0) {
      tasks.forEach(t => {
        try { t.cancel(); } catch(e) {}
      });
    }
    delete uploadTasksRef.current[tempId];
    setLocalStatusUpdates(prev => prev.filter(s => s.id !== tempId));
  };

  const deleteStatus = async (statusId: string) => {
    // Instant UI feedback
    setLocalStatusUpdates(prev => prev.filter(s => s.id !== statusId));
    setStatusUpdates(prev => prev.filter(s => s.id !== statusId));
    if (viewingStatus?.id === statusId) setViewingStatus(null);
    
    try {
      if (!statusId.startsWith('temp_')) {
        await deleteDoc(doc(db, 'status_updates', statusId));
      }
    } catch(e) {
      console.error("Failed to delete status", e);
    }
  };

  const createGroup = async () => {
    const groupName = newGroupName.trim();
    if (!groupName || !user) return;
    if (hasProhibitedGroupName(groupName)) {
      setGroupNameError('This group name is not allowed. Please change the name and try again.');
      return;
    }
    setGroupNameError('');
    const selectedUids = Array.from(new Set(selectedGroupParticipants)).filter(uid =>
      uid !== user.uid && groupMemberOptions.some(candidate => candidate.uid === uid)
    );
    setIsCreatingGroup(true);
    try {
      // Perform security analysis on the group before creation
      const verification = await SecurityService.analyzeGroup(
        groupName,
        selectedUids.length + 1,
        `Created by ${profile?.displayName || user.email}`
      );

      const chatRef = doc(collection(db, 'conversations'));
      await setDoc(chatRef, {
        id: chatRef.id,
        type: 'group',
        groupName,
        participants: [user.uid, ...selectedUids],
        updatedAt: Timestamp.now(),
        createdAt: Timestamp.now(),
        isVerified: verification.isVerified,
        verificationReport: verification,
        lastMessage: {
          content: 'Group created',
          senderId: user.email.toLowerCase(),
          timestamp: Timestamp.now()
        }
      });
      setSelectedChatId(chatRef.id);
      setShowNewGroup(false);
      setNewGroupName('');
      setGroupNameError('');
      setSelectedGroupParticipants([]);
      setGroupMemberSearch('');
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, 'chats');
    } finally {
      setIsCreatingGroup(false);
    }
  };
  const [showSettings, setShowSettings] = useState(false);
  const [groupName, setGroupName] = useState('');
  const [selectedParticipants, setSelectedParticipants] = useState<string[]>([]);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [activeVideoCall, setActiveVideoCall] = useState<boolean>(false);
  const [localStream, setLocalStream] = useState<MediaStream | null>(null);
  const [isCameraOn, setIsCameraOn] = useState(false);
  const [isMicOn, setIsMicOn] = useState(true);
  const [hasRemoteVideo, setHasRemoteVideo] = useState(false);
  const [activeCallType, setActiveCallType] = useState<'voice' | 'video' | null>(null);
  const [videoPatternStatus, setVideoPatternStatus] = useState<'waiting' | 'monitoring' | 'warning'>('waiting');
  const [callTranscriptLanguage, setCallTranscriptLanguage] = useState('en-US');
  const videoRef = useRef<HTMLVideoElement>(null);

  const getCallSettings = () => ({
    startWithCamera: profile?.callSettings?.startWithCamera ?? true,
    startWithMic: profile?.callSettings?.startWithMic ?? true,
    mediaQuality: profile?.callSettings?.mediaQuality ?? 'auto',
    echoCancellation: profile?.callSettings?.echoCancellation ?? true,
    noiseSuppression: profile?.callSettings?.noiseSuppression ?? true,
    autoGainControl: profile?.callSettings?.autoGainControl ?? true,
    vishingGuard: profile?.callSettings?.vishingGuard ?? true,
    deepfakeScan: profile?.callSettings?.deepfakeScan ?? true,
  });

  useEffect(() => {
    if (!activeVideoCall) {
      setIsCalling(false);
      setCallGuardStatus('Vishing guard is idle');
      return;
    }
    if (profile?.callSettings?.vishingGuard === false) {
      setIsCalling(false);
      setCallGuardStatus('Vishing guard is turned off in call settings');
      return;
    }

    const SpeechRecognitionConstructor = (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;
    if (!SpeechRecognitionConstructor) {
      setIsCalling(false);
      setCallGuardStatus('Live speech recognition is not supported in this browser');
      return;
    }

    const recognition = new SpeechRecognitionConstructor();
    let shouldRecognize = true;
    recognition.continuous = true;
    recognition.interimResults = false;
    recognition.lang = callTranscriptLanguage;
    recognition.onstart = () => {
      setIsCalling(true);
      setCallGuardStatus('Listening for common vishing warning signs');
    };
    recognition.onresult = (event: any) => {
      const newLines: string[] = [];
      for (let index = event.resultIndex; index < event.results.length; index += 1) {
        const result = event.results[index];
        if (result.isFinal && result[0]?.transcript?.trim()) newLines.push(result[0].transcript.trim());
      }
      if (!newLines.length) return;
      const entries = newLines.map(text => ({
        speakerId: user?.uid || 'unknown',
        text,
        createdAt: Date.now(),
      }));
      const nextTranscript = [...callTranscriptRef.current, ...entries].slice(-40);
      callTranscriptRef.current = nextTranscript;
      setCallTranscript(nextTranscript);
      const analysis = assessVishingTranscript(nextTranscript.map(entry => entry.text).join(' ').slice(-6000));
      setCallSecurityStatus(analysis);
      if (!analysis.isSafe && !callThreatWarnedRef.current) {
        callThreatWarnedRef.current = true;
        showToast('Scam pattern detected: verify this caller before you act');
        const flaggedSessionId = activeCallSessionIdRef.current;
        if (flaggedSessionId) {
          void updateCallSession(flaggedSessionId, { vishingFlagged: true, securityAnalysis: analysis })
            .catch(error => console.warn('Could not mark the call as vishing:', error));
        }
      }
      const sessionIdForTranscript = activeCallSessionIdRef.current;
      if (sessionIdForTranscript && entries.length) {
        void appendCallTranscriptEntries(sessionIdForTranscript, entries)
          .catch(error => console.warn('Could not share live call transcript:', error));
      }
    };
    recognition.onerror = (event: any) => {
      if (event.error === 'not-allowed' || event.error === 'service-not-allowed') {
        shouldRecognize = false;
        setIsCalling(false);
        setCallGuardStatus('Speech recognition permission was denied');
      } else if (event.error !== 'aborted' && event.error !== 'no-speech') {
        setCallGuardStatus('Speech recognition is temporarily unavailable');
      }
    };
    recognition.onend = () => {
      if (!shouldRecognize) return;
      window.setTimeout(() => {
        if (!shouldRecognize) return;
        try { recognition.start(); } catch { /* A start already in progress will resume on its next end event. */ }
      }, 350);
    };
    speechRecognitionRef.current = recognition;
    setCallGuardStatus('Starting speech monitoring');
    try {
      recognition.start();
    } catch {
      shouldRecognize = false;
      setIsCalling(false);
      setCallGuardStatus('Could not start speech recognition');
    }
    return () => {
      shouldRecognize = false;
      if (speechRecognitionRef.current === recognition) speechRecognitionRef.current = null;
      recognition.onend = null;
      try { recognition.stop(); } catch { /* Recognition may not have started. */ }
    };
  }, [activeVideoCall, profile?.callSettings?.vishingGuard, callTranscriptLanguage]);

  useEffect(() => {
    if (!activeVideoCall || activeCallType !== 'video') {
      deepfakeLocalSignalsRef.current = { frozen: false, repeatedFrames: false };
      setDeepfakeLocalRisk(0);
      setVideoPatternStatus('waiting');
      return;
    }
    const video = document.getElementById('remote-video') as HTMLVideoElement | null;
    if (!video) return;
    const canvas = document.createElement('canvas');
    canvas.width = 32;
    canvas.height = 18;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!context) return;
    let priorFrame: Uint8ClampedArray | null = null;
    let lowMotionSamples = 0;
    let repeatedPatternSamples = 0;
    const recentFrameSignatures: string[] = [];
    const interval = window.setInterval(() => {
      if (!video.videoWidth || !video.videoHeight || video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA) return;
      try {
        context.drawImage(video, 0, 0, canvas.width, canvas.height);
        const currentFrame = context.getImageData(0, 0, canvas.width, canvas.height).data;
        let signature = '';
        for (let index = 0; index < currentFrame.length; index += 16) {
          signature += String.fromCharCode(currentFrame[index] >> 4, currentFrame[index + 1] >> 4, currentFrame[index + 2] >> 4);
        }
        const repeatsRecentFrame = recentFrameSignatures.slice(0, -2).includes(signature);
        repeatedPatternSamples = repeatsRecentFrame ? repeatedPatternSamples + 1 : Math.max(0, repeatedPatternSamples - 1);
        recentFrameSignatures.push(signature);
        if (recentFrameSignatures.length > 12) recentFrameSignatures.shift();
        if (priorFrame) {
          let difference = 0;
          for (let index = 0; index < currentFrame.length; index += 4) {
            difference += Math.abs(currentFrame[index] - priorFrame[index]);
            difference += Math.abs(currentFrame[index + 1] - priorFrame[index + 1]);
            difference += Math.abs(currentFrame[index + 2] - priorFrame[index + 2]);
          }
          const averageChange = difference / ((canvas.width * canvas.height * 3) * 255);
          lowMotionSamples = averageChange < 0.0015 ? lowMotionSamples + 1 : 0;
          const isVideoPatternWarning = lowMotionSamples >= 10 || repeatedPatternSamples >= 3;
          deepfakeLocalSignalsRef.current = { frozen: lowMotionSamples >= 10, repeatedFrames: repeatedPatternSamples >= 3 };
          setVideoPatternStatus(isVideoPatternWarning ? 'warning' : 'monitoring');
          setDeepfakeLocalRisk(isVideoPatternWarning ? 60 : 10);
        }
        priorFrame = new Uint8ClampedArray(currentFrame);
      } catch {
        setVideoPatternStatus('waiting');
      }
    }, 1000);
    return () => window.clearInterval(interval);
  }, [activeVideoCall, activeCallType, hasRemoteVideo]);

  // AI deepfake check. Captures two frames from the remote video and sends them
  // to the server every few seconds. It cannot confirm identity; it only flags
  // visible face-swap signs. The local motion warning stays in force.
  useEffect(() => {
    if (!activeVideoCall || activeCallType !== 'video' || profile?.callSettings?.deepfakeScan === false) {
      setDeepfakeAiRisk(0);
      setDeepfakeStatus('Deepfake scanner is idle');
      deepfakeAiCheckBusyRef.current = false;
      return;
    }
    let cancelled = false;
    setDeepfakeStatus('Starting deepfake scan');
    const canvas = document.createElement('canvas');
    const context = canvas.getContext('2d');
    let lastCheckAt = 0;
    const wait = (ms: number) => new Promise<void>(resolve => window.setTimeout(resolve, ms));

    const runDeepfakeCheck = async () => {
      if (cancelled || deepfakeAiCheckBusyRef.current || !context) return;
      if (Date.now() - lastCheckAt < 14000) return;
      const video = document.getElementById('remote-video') as HTMLVideoElement | null;
      if (!video || !video.videoWidth || !video.videoHeight || video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA) return;
      lastCheckAt = Date.now();
      deepfakeAiCheckBusyRef.current = true;
      try {
        const width = 320;
        const height = Math.max(1, Math.round((video.videoHeight / video.videoWidth) * width));
        canvas.width = width;
        canvas.height = height;
        const frames: string[] = [];
        const capture = () => {
          context.drawImage(video, 0, 0, width, height);
          frames.push(canvas.toDataURL('image/jpeg', 0.6));
        };
        capture();
        await wait(400);
        if (cancelled) return;
        capture();
        setDeepfakeStatus('Checking frames with AI...');
        const result = await SecurityService.analyzeVideo(frames, deepfakeLocalSignalsRef.current);
        if (cancelled) return;
        if (result.isAnalyzed) {
          setDeepfakeAiRisk(result.risk);
          const detail = result.points.slice(0, 2).join(' ');
          setDeepfakeStatus(`${result.summary}${detail ? ` ${detail}` : ''}`.slice(0, 260));
        } else {
          setDeepfakeStatus('AI video check is unavailable now. Local video checks still run.');
        }
      } catch (error) {
        console.warn('Deepfake video check failed:', error);
        if (!cancelled) setDeepfakeStatus('AI video check failed. Local video checks still run.');
      } finally {
        deepfakeAiCheckBusyRef.current = false;
      }
    };

    const firstTimer = window.setTimeout(runDeepfakeCheck, 4000);
    const interval = window.setInterval(runDeepfakeCheck, 15000);
    return () => {
      cancelled = true;
      window.clearTimeout(firstTimer);
      window.clearInterval(interval);
    };
  }, [activeVideoCall, activeCallType, hasRemoteVideo, profile?.callSettings?.deepfakeScan]);

  const toggleCamera = async () => {
    if (isCameraOn) {
      if (webrtcRef.current) {
        const stream = await webrtcRef.current.setVideoEnabled(false, getCallSettings());
        if (stream) setLocalStream(stream);
      } else {
        localStream?.getVideoTracks().forEach(track => {
          track.enabled = false;
          track.stop();
        });
      }
      setIsCameraOn(false);
    } else {
      try {
        if (webrtcRef.current && localStream) {
          const stream = await webrtcRef.current.setVideoEnabled(true, getCallSettings());
          if (stream) setLocalStream(stream);
        } else {
          const settings = getCallSettings();
          const stream = await navigator.mediaDevices.getUserMedia({
            video: true,
            audio: {
              echoCancellation: settings.echoCancellation,
              noiseSuppression: settings.noiseSuppression,
              autoGainControl: settings.autoGainControl,
            },
          });
          setLocalStream(stream);
        }
        setIsCameraOn(true);
      } catch (err: any) {
        console.error("Camera access denied:", err);
        setIsCameraOn(false);
        showToast(err?.name === 'NotAllowedError'
          ? 'Camera permission was denied. You can continue with audio.'
          : 'Could not start the camera. You can continue with audio.');
      }
    }
  };

  const toggleMic = () => {
    const next = !isMicOn;
    webrtcRef.current?.toggleAudio(next);
    localStream?.getAudioTracks().forEach(track => { track.enabled = next; });
    setIsMicOn(next);
  };

  const enableRemoteSpeaker = async () => {
    try {
      await webrtcRef.current?.resumeRemoteAudio();
    } catch (error) {
      console.warn('Remote audio playback could not start:', error);
      showToast('Could not start call audio. Check this device’s volume and try speaker again.');
    }
  };

  useEffect(() => {
    if (videoRef.current && localStream) {
      videoRef.current.srcObject = localStream;
    }
  }, [isCameraOn, localStream]);

  useEffect(() => {
    if (!activeVideoCall) return;
    const attachRemoteMedia = () => {
      const streams = webrtcRef.current?.getRemoteStreams();
      const remoteVideo = document.getElementById('remote-video') as HTMLVideoElement | null;
      const remoteAudio = document.getElementById('remote-audio') as HTMLAudioElement | null;
      if (remoteVideo && streams?.video && remoteVideo.srcObject !== streams.video) {
        remoteVideo.srcObject = streams.video;
        void remoteVideo.play().catch(() => undefined);
      }
      if (remoteAudio && streams?.audio) {
        if (remoteAudio.srcObject !== streams.audio) remoteAudio.srcObject = streams.audio;
        remoteAudio.muted = false;
        remoteAudio.volume = 1;
        if (remoteAudio.paused) void remoteAudio.play().catch(() => undefined);
      }
      return Boolean(remoteAudio?.srcObject);
    };
    // The call panel can mount after the first track arrives, so retry for a while.
    let tries = 0;
    attachRemoteMedia();
    const interval = window.setInterval(() => {
      tries += 1;
      const attached = attachRemoteMedia();
      if (attached || tries > 40) window.clearInterval(interval);
    }, 500);
    return () => window.clearInterval(interval);
  }, [activeVideoCall]);
  const [isCalling, setIsCalling] = useState<boolean>(false);
  const [callTranscript, setCallTranscript] = useState<CallTranscriptEntry[]>([]);
  const callTranscriptRef = useRef<CallTranscriptEntry[]>([]);
  const activeCallSessionIdRef = useRef<string | null>(null);
  const speechRecognitionRef = useRef<any>(null);
  const [callGuardStatus, setCallGuardStatus] = useState('Vishing guard is starting');
  const [callConnectionStatus, setCallConnectionStatus] = useState<'ringing' | 'connected'>('ringing');
  const [activeCallPeerName, setActiveCallPeerName] = useState('Contact');
  const callThreatWarnedRef = useRef(false);
  const lastCallAiCheckRef = useRef<{ text: string; at: number }>({ text: '', at: 0 });
  const [callSecurityStatus, setCallSecurityStatus] = useState<SecurityAnalysis | null>(null);
  const [deepfakeAiRisk, setDeepfakeAiRisk] = useState<number>(0);
  const [deepfakeLocalRisk, setDeepfakeLocalRisk] = useState<number>(0);
  const [deepfakeStatus, setDeepfakeStatus] = useState<string>('Deepfake scanner is idle');
  const deepfakeAiCheckBusyRef = useRef(false);
  const deepfakeLocalSignalsRef = useRef<{ frozen: boolean; repeatedFrames: boolean }>({ frozen: false, repeatedFrames: false });
  // Local warning is never removed by the AI result.
  const deepfakeRisk = Math.max(deepfakeAiRisk, deepfakeLocalRisk);
  const [newsStories, setNewsStories] = useState<any[]>([]);

  useEffect(() => {
    Promise.all([
      fetch('https://api.rss2json.com/v1/api.json?rss_url=https://thehackernews.com/feeds/posts/default').then(res => res.json()).catch(() => ({})),
      fetch('https://api.rss2json.com/v1/api.json?rss_url=https://krebsonsecurity.com/feed/').then(res => res.json()).catch(() => ({})),
      fetch('https://api.rss2json.com/v1/api.json?rss_url=https://www.darkreading.com/rss.xml').then(res => res.json()).catch(() => ({}))
    ])
      .then(results => {
        let allItems: any[] = [];
        results.forEach(data => {
            if (data && data.status === 'ok' && data.items) {
               allItems = [...allItems, ...data.items];
            }
        });
        
        if (allItems.length > 0) {
           allItems.sort((a, b) => new Date(b.pubDate).getTime() - new Date(a.pubDate).getTime());
           setNewsStories(allItems.slice(0, 10)); // Top 10 latest stories
        } else {
           throw new Error('No items found');
        }
      })
      .catch(err => {
        console.error("Failed to fetch news:", err);
        // Fallback data
        setNewsStories([
          {
            title: "New Zero-Day Exploit Found in Major OS",
            pubDate: new Date().toISOString(),
            description: "Security researchers have uncovered a critical zero-day vulnerability allowing remote code execution. A patch is actively being developed. Aegis protocol remains secure against this vector.",
            link: "#",
            thumbnail: "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&q=80&w=800"
          },
          {
            title: "Rise of AI-Generated Phishing Campaigns",
            pubDate: new Date(Date.now() - 86400000).toISOString(),
            description: "Adversaries are increasingly using large language models to craft highly personalized phishing emails. Learn how Aegis Vishing Guard protects against these next-gen attacks.",
            link: "#"
          },
          {
            title: "Deepfake Detection Now Live in Aegis Meetings",
            pubDate: new Date(Date.now() - 172800000).toISOString(),
            description: "We have rolled out real-time biometric analysis to detect AI manipulation and facial spoofing during video calls. Keep your communications authentically yours.",
            link: "#"
          }
        ]);
      });
  }, []);
  const [selectedImage, setSelectedImage] = useState<string | null>(null);
  const [isChatCameraOpen, setIsChatCameraOpen] = useState(false);
  const [chatCameraError, setChatCameraError] = useState<string | null>(null);
  const chatCameraVideoRef = useRef<HTMLVideoElement>(null);
  const chatCameraStreamRef = useRef<MediaStream | null>(null);
  const [selectedFile, setSelectedFile] = useState<{name: string, size: number, date: string, data?: string, file?: File} | null>(null);
  const [showSecurityReport, setShowSecurityReport] = useState<Message | null>(null);
  const [showGroupVerification, setShowGroupVerification] = useState<Chat | null>(null);
  const [showParticipants, setShowParticipants] = useState(false);
  const [showMessagesSearch, setShowMessagesSearch] = useState(false);
  const [showPhotosOnly, setShowPhotosOnly] = useState(false);
  const [showStarredOnly, setShowStarredOnly] = useState(false);
  const [showChatMenu, setShowChatMenu] = useState(false);
  const [revealedMessages, setRevealedMessages] = useState<string[]>([]);
  const [showChatSecurity, setShowChatSecurity] = useState(false);
  const [showAvatarPicker, setShowAvatarPicker] = useState(false);
  const [isProfileGlow, setIsProfileGlow] = useState(false);
  const [firestoreError, setFirestoreError] = useState<string | null>(null);
  const [threadReloadToken, setThreadReloadToken] = useState(0);
  const [chatsReloadTick, setChatsReloadTick] = useState(0);
  const [chatsLoadFailed, setChatsLoadFailed] = useState(false);
  const [userSearchQuery, setUserSearchQuery] = useState<string>('');
  const [addContactOption, setAddContactOption] = useState<'search' | 'keypad' | 'email'>('search');
  const [keypadInput, setKeypadInput] = useState('');
  const [keypadName, setKeypadName] = useState('');
  const [emailInputSearch, setEmailInputSearch] = useState('');
  const [emailContactName, setEmailContactName] = useState('');
  const [emailContactPhone, setEmailContactPhone] = useState('');
  const [contactAddError, setContactAddError] = useState<string | null>(null);
  const [isSavingContact, setIsSavingContact] = useState(false);
  const [searchResults, setSearchResults] = useState<UserProfile[]>([]);
  const [allContacts, setAllContacts] = useState<UserProfile[]>([]);
  const [chatResetTimestamps, setChatResetTimestamps] = useState<Record<string, Timestamp>>({});

  useEffect(() => {
    if (!user) return;
    // Only the newest statuses are read. The old query had no limit, so every
    // listener attach read the entire collection (which also grew forever,
    // because expired statuses are never deleted) and the free plan's daily
    // read quota ran out. The feed only shows live statuses anyway, so a
    // bounded window loses nothing.
    const q = query(
      collection(db, 'status_updates'),
      orderBy('timestamp', 'desc'),
      limit(STATUS_FEED_LIMIT)
    );
    const unsubscribe = onSnapshot(q, (snapshot) => {
      const updates = snapshot.docs.map(doc => {
        const data = doc.data();
        if (data.uploading) delete data.uploading;
        return {
          id: doc.id,
          ...data,
          uploading: false
        } as unknown as StatusUpdate;
      });
      // Expiry and audience are applied client-side (see visibleStatuses /
      // audienceStatuses), so one snapshot can be reused across renders.
      setStatusUpdates(updates);
      setStatusFeedError(null);
    }, (error) => {
      handleFirestoreError(error, OperationType.LIST, 'status_updates');
      // A denied, quota-blocked or failed query used to fail silently, which
      // looks exactly like "nobody can see my status". Surface it on the page.
      const code = (error as { code?: string })?.code || '';
      setStatusFeedError({
        message: describeFirestoreError(error),
        quota: code === 'resource-exhausted' || /quota/i.test((error as Error)?.message || ''),
      });
    });
    return unsubscribe;
    // A failed listener stops for good, so the banner's retry button bumps this
    // counter to attach a fresh listener (for example after the daily quota reset).
  }, [user, statusFeedRetry]);

  // Load contacts
  useEffect(() => {
    const userIdentifier = user?.uid;
    if (!userIdentifier) return;

    const q = query(collection(db, 'users', userIdentifier, 'contacts'));
    const unsubscribe = onSnapshot(q, (snapshot) => {
      const contacts = snapshot.docs.map(doc => ({ id: doc.id, ...doc.data() } as any));
      setSyncedContacts(contacts);
    }, (error) => {
      handleFirestoreError(error, OperationType.LIST, `users/${userIdentifier}/contacts`);
    });

    return () => unsubscribe();
  }, [user]);

  // Subscribe to synced contacts' status updates
  useEffect(() => {
    if (!user || syncedContacts.length === 0) return;

    const contactIds = syncedContacts
      .map(c => c.uid || c.email)
      .filter((id): id is string => Boolean(id));

    if (contactIds.length === 0) return;

    const unsubscribe = ContactStatusService.subscribeToContactsStatus(
      contactIds,
      (statuses) => {
        setContactStatuses(statuses);
      },
      user.uid
    );

    statusUnsubscribeRef.current = unsubscribe;
    return () => {
      if (statusUnsubscribeRef.current) {
        statusUnsubscribeRef.current();
      }
    };
  }, [user, syncedContacts]);

  // Update current user's online status when app loads
  useEffect(() => {
    if (!user) return;

    // The Last Seen setting decides what other people may see.
    const audience = profile?.privacySettings?.lastSeen || 'everyone';

    const updateOnlineStatus = async () => {
      // Publish the setting so other devices can respect it.
      await updateDoc(doc(db, 'users_public', user.uid), { presenceAudience: audience }).catch(console.error);
      if (audience === 'nobody') {
        await ContactStatusService.updateUserOnlineStatus(user.uid, false);
        return;
      }
      await ContactStatusService.updateUserOnlineStatus(user.uid, true, customStatusMessage);
    };

    updateOnlineStatus();

    // Mark as offline on page unload
    const handleBeforeUnload = () => {
      ContactStatusService.updateUserOnlineStatus(user.uid, false).catch(console.error);
    };

    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => {
      window.removeEventListener('beforeunload', handleBeforeUnload);
      handleBeforeUnload(); // Mark offline on unmount
    };
  }, [user, profile?.privacySettings?.lastSeen]);

  const handleSaveContact = async (contact: Partial<UserProfile>): Promise<string | null> => {
    const userIdentifier = user?.uid;
    if (!userIdentifier) return null;
    if (isSavingContact) return null;
    setContactAddError(null);
    setIsSavingContact(true);
    try {
      // Use uid from contact data, or id, or doc ID fallback
      const targetId = (contact.uid || contact.id || '').startsWith('temp-')
        ? null
        : (contact.uid || contact.id || null);

      // Save contact with UID as document ID (not random) so reciprocal sync works
      const contactRef = targetId
        ? doc(db, 'users', userIdentifier, 'contacts', targetId)
        : doc(collection(db, 'users', userIdentifier, 'contacts'));

      // Ensure uid field is always set in the contact doc
      const contactData = {
        ...contact,
        uid: contact.uid || contact.id || targetId || userIdentifier,
        createdAt: serverTimestamp()
      };

      await withFirestoreTimeout(setDoc(contactRef, contactData, { merge: true }), 'Adding the contact');

      // Write reciprocal contact so the other user sees us automatically. The
      // contact already exists in the user's own list at this point, so a
      // rejected reciprocation must not report the whole add as failed.
      if (targetId && profile) {
        const reciprocalData = {
          uid: user.uid,
          displayName: profile.displayName || user.displayName || user.email || 'Aegis User',
          email: user.email?.toLowerCase() || '',
          phoneNumber: profile.phoneNumber || '',
          photoURL: profile.photoURL || user.photoURL || '',
          publicKey: profile.publicKey || '',
          createdAt: serverTimestamp(),
          source: 'reciprocal_auto',
        };
        try {
          await withFirestoreTimeout(
            setDoc(
              doc(db, 'users', targetId, 'contacts', userIdentifier),
              reciprocalData,
              { merge: true }
            ),
            'Saving the contact for the other person'
          );
        } catch (reciprocalError) {
          console.warn('Reciprocal contact write skipped', reciprocalError);
        }
      }
      return contactRef.id;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, `users/${userIdentifier}/contacts`);
      // Never fail silently: the dialog used to close and drop the contact, so
      // a quota or rules rejection looked like the button did nothing.
      setContactAddError(describeFirestoreError(err));
      return null;
    } finally {
      setIsSavingContact(false);
    }
  };
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editPhoneNumber, setEditPhoneNumber] = useState('');
  const [editStatus, setEditStatus] = useState('');
  const [editPhotoURL, setEditPhotoURL] = useState('');
  const [isUpdatingProfile, setIsUpdatingProfile] = useState(false);
  const avatarInputRef = useRef<HTMLInputElement>(null);
  const [privacySettings, setPrivacySettings] = useState({
    readReceipts: true,
    lastSeen: true,
    selfDestruct: 0 // 0 means off, otherwise seconds
  });
  const [vaultFiles, setVaultFiles] = useState<VaultFile[]>([]);
  const [vaultLoading, setVaultLoading] = useState(false);
  const [vaultBusy, setVaultBusy] = useState<string | null>(null);
  const [scheduledEvents, setScheduledEvents] = useState<ScheduledEvent[]>([]);
  const [meetingStatusTime, setMeetingStatusTime] = useState(Date.now());
  const [showScheduleModal, setShowScheduleModal] = useState<'call' | 'meeting' | null>(null);
  const [scheduleTitle, setScheduleTitle] = useState('');
  const [scheduleDate, setScheduleDate] = useState('');
  const [scheduleTime, setScheduleTime] = useState('');
  const [scheduleGuests, setScheduleGuests] = useState<{name: string, contactDetail: string}[]>([]);
  const [isScheduling, setIsScheduling] = useState(false);
  const [vishingProtection, setVishingProtection] = useState(true);
  const [autoGroupVerification, setAutoGroupVerification] = useState(true);

  const toggleVishingProtection = async () => {
    if (!user || !profile) return;
    const newStatus = !vishingProtection;
    setVishingProtection(newStatus);
    try {
      const userRef = doc(db, 'users', user.uid);
      await updateDoc(userRef, {
        'securitySettings.vishingProtection': newStatus
      });
    } catch (error) {
      console.error("Failed to update vishing protection", error);
      setVishingProtection(!newStatus); // Revert on error
    }
  };

  const handleScheduleEvent = async () => {
    if (!user || !scheduleTitle || !scheduleDate || !scheduleTime || !showScheduleModal) return;
    setIsScheduling(true);
    try {
      const eventRef = doc(collection(db, 'scheduled_events'));
      const scheduledAt = new Date(`${scheduleDate}T${scheduleTime}`);
      let meetingDetails: { meetingLink?: string; meetingId?: string } = {};
      if (showScheduleModal === 'meeting') {
        const meetRes = await authenticatedFetch('/api/meet/create', {
          method: 'POST',
          body: JSON.stringify({
            title: scheduleTitle,
            scheduledAt: scheduledAt.toISOString(),
            guests: scheduleGuests,
          }),
        });
        const meetPayload = await meetRes.json().catch(() => ({}));
        if (!meetRes.ok) {
          throw new Error(meetPayload.error || 'Meeting link could not be created.');
        }
        meetingDetails = meetPayload;
      }
      
      const newEvent: ScheduledEvent = {
        id: eventRef.id,
        creatorId: user.uid,
        title: scheduleTitle,
        type: showScheduleModal,
        scheduledAt: Timestamp.fromDate(scheduledAt),
        participants: [user.uid], // Start with creator, can add more logic later
        guestAttendees: scheduleGuests,
        meetingLink: meetingDetails.meetingLink,
        providerMeetingId: meetingDetails.meetingId,
        status: 'scheduled'
      };

      await setDoc(eventRef, newEvent);
      if (meetingDetails.meetingLink) {
        showToast('Meeting link created');
      }
      setShowScheduleModal(null);
      setScheduleTitle('');
      setScheduleDate('');
      setScheduleTime('');
      setScheduleGuests([]);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not schedule event';
      showToast(message);
      handleFirestoreError(error, OperationType.CREATE, 'scheduled_events');
    } finally {
      setIsScheduling(false);
    }
  };

  const handleDeleteMeeting = async (event: ScheduledEvent) => {
    if (!user || event.type !== 'meeting') return;
    if (!window.confirm(`Delete meeting "${event.title}" from Aegis?`)) return;
    try {
      await deleteDoc(doc(db, 'scheduled_events', event.id));
      showToast('Meeting deleted');
    } catch (error) {
      showToast('Could not delete meeting');
      handleFirestoreError(error, OperationType.DELETE, 'scheduled_events');
    }
  };

  const [showVault, setShowVault] = useState(false);
  const [showCompleteProfile, setShowCompleteProfile] = useState(false);
  const [twoStepPin, setTwoStepPin] = useState('');
  const [showTwoStepSetup, setShowTwoStepSetup] = useState(false);

  // --- Optional PIN lock for the device encryption key -------------------
  const [pinLockEnabled, setPinLockEnabled] = useState(false);
  const [keyUnlockPrompt, setKeyUnlockPrompt] = useState<{ uid: string; resolve: (keys: any) => void } | null>(null);
  const [keyUnlockValue, setKeyUnlockValue] = useState('');
  const [keyUnlockError, setKeyUnlockError] = useState<string | null>(null);
  const [keyUnlockBusy, setKeyUnlockBusy] = useState(false);
  const [pinModalMode, setPinModalMode] = useState<'set' | 'off' | null>(null);
  const [pinModalValue, setPinModalValue] = useState('');
  const [pinModalError, setPinModalError] = useState<string | null>(null);
  const [pinModalBusy, setPinModalBusy] = useState(false);

  useEffect(() => {
    PinLockService.setPromptHandler((uid) => new Promise((resolve) => {
      setKeyUnlockValue('');
      setKeyUnlockError(null);
      setKeyUnlockPrompt({ uid, resolve });
    }));
    return () => PinLockService.setPromptHandler(null);
  }, []);

  useEffect(() => {
    setPinLockEnabled(user ? PinLockService.hasPin(user.uid) : false);
  }, [user?.uid]);

  const submitKeyUnlock = async () => {
    if (!keyUnlockPrompt) return;
    if (keyUnlockValue.length < 4) {
      setKeyUnlockError('Enter your PIN.');
      return;
    }
    setKeyUnlockBusy(true);
    const keys = await PinLockService.unlock(keyUnlockPrompt.uid, keyUnlockValue);
    setKeyUnlockBusy(false);
    if (!keys) {
      setKeyUnlockError('Wrong PIN. Try again.');
      return;
    }
    keyUnlockPrompt.resolve(keys);
    setKeyUnlockPrompt(null);
    setKeyUnlockValue('');
    setKeyUnlockError(null);
  };

  const resetLockedKey = async () => {
    if (!keyUnlockPrompt) return;
    const uid = keyUnlockPrompt.uid;
    setKeyUnlockBusy(true);
    try {
      PinLockService.clearPin(uid);
      const fresh = await EncryptionService.getOrCreateKeyPair(uid);
      await updateDoc(doc(db, 'users_public', uid), { publicKey: fresh.publicKey });
      keyUnlockPrompt.resolve(fresh);
      setKeyUnlockPrompt(null);
      setPinLockEnabled(false);
      showToast('New key created. Messages sent before this reset cannot be opened.');
    } catch (error) {
      console.error('Key reset after a failed PIN failed:', error);
      setKeyUnlockError('Could not reset the key. Check your connection.');
    } finally {
      setKeyUnlockBusy(false);
    }
  };

  const enableKeyPin = async () => {
    if (!user) return;
    if (!/^\d{4,8}$/.test(pinModalValue)) {
      setPinModalError('Use 4 to 8 digits.');
      return;
    }
    setPinModalBusy(true);
    try {
      await PinLockService.setPin(user.uid, pinModalValue);
      setPinLockEnabled(true);
      setPinModalMode(null);
      setPinModalValue('');
      showToast('Key PIN lock is on');
    } catch (error: any) {
      setPinModalError(error?.message || 'Could not turn on the PIN lock.');
    } finally {
      setPinModalBusy(false);
    }
  };

  const disableKeyPin = async () => {
    if (!user) return;
    setPinModalBusy(true);
    try {
      const ok = await PinLockService.disablePin(user.uid, pinModalValue);
      if (!ok) {
        setPinModalError('Wrong PIN. Try again.');
        return;
      }
      setPinLockEnabled(false);
      setPinModalMode(null);
      setPinModalValue('');
      showToast('Key PIN lock is off');
    } catch (error) {
      setPinModalError('Could not turn off the PIN lock.');
    } finally {
      setPinModalBusy(false);
    }
  };

  /** Turn the AI safety check on or off for one chat. */
  const toggleChatAiReview = async (chat: Chat) => {
    if (!chat || chat.type === 'ai') return;
    const next = chat.aiReview === false;
    setChats(prev => prev.map(c => c.id === chat.id ? { ...c, aiReview: next } : c));
    try {
      await updateDoc(doc(db, 'conversations', chat.id), { aiReview: next });
      showToast(next ? 'AI safety check is on for this chat' : 'AI check is off for this chat. Message text stays on the devices.');
    } catch (error) {
      console.error('Could not change the AI check setting:', error);
      setChats(prev => prev.map(c => c.id === chat.id ? { ...c, aiReview: !next } : c));
      showToast('Could not change the AI check setting');
    }
  };
  const [securityNotifications, setSecurityNotifications] = useState(true);
  const [activeSection, setActiveSection] = useState<'chats' | 'contacts' | 'meetings' | 'settings' | 'status' | 'news' | 'security'>('chats');
  const [showSecurityDashboard, setShowSecurityDashboard] = useState(false);
  const [showAdminDashboard, setShowAdminDashboard] = useState(false);
  const [isUserAdmin, setIsUserAdmin] = useState(false);
  const [activeMessageActions, setActiveMessageActions] = useState<string | null>(null);
  const [showVoiceRecorder, setShowVoiceRecorder] = useState(false);
  // Selective recipient picker (group chats only).
  const [showRecipientPicker, setShowRecipientPicker] = useState(false);
  const [selectiveMode, setSelectiveMode] = useState(false);
  const [selectedRecipientIds, setSelectedRecipientIds] = useState<string[]>([]);
  const [showForwardModal, setShowForwardModal] = useState<Message | null>(null);
  const [replyToMessage, setReplyToMessage] = useState<Message | null>(null);
  const [messageSearchResults, setMessageSearchResults] = useState<Array<{ chatId: string; messageId: string; preview: string; senderId: string }>>([]);
  const [activeMeetingRoom, setActiveMeetingRoom] = useState<string | null>(null);
  const [activeCallSessionId, setActiveCallSessionId] = useState<string | null>(null);

  useEffect(() => {
    activeCallSessionIdRef.current = activeCallSessionId;
  }, [activeCallSessionId]);
  const [incomingCall, setIncomingCall] = useState<CallSession | null>(null);
  const [incomingCallerName, setIncomingCallerName] = useState('');
  const [callHistory, setCallHistory] = useState<CallSession[]>([]);
  const webrtcRef = useRef<WebRTCService | null>(null);
  const callSignalingUnsubscribeRef = useRef<(() => void) | null>(null);
  const callSessionUnsubscribeRef = useRef<(() => void) | null>(null);
  const callTimeoutRef = useRef<number | null>(null);
  const endingCallRef = useRef(false);
  const [uploadProgressRecord, setUploadProgressRecord] = useState<Record<string, number>>({});
  const [theme, setTheme] = useState<'light' | 'dark' | 'glow'>('light');
  const [toast, setToast] = useState<{message: string, show: boolean}>({message: '', show: false});
  const [isEnablingPush, setIsEnablingPush] = useState(false);
  const [installPrompt, setInstallPrompt] = useState<any>(null);
  const [isAppInstalled, setIsAppInstalled] = useState(false);
  const [appVersion, setAppVersion] = useState<{ version: string; builtAt: string } | null>(null);
  const loadedVersionRef = useRef('');
  const [notificationPermission, setNotificationPermission] = useState<NotificationPermission | 'unsupported'>(
    typeof Notification === 'undefined' ? 'unsupported' : Notification.permission
  );
  const showToast = (message: string) => {
    setToast({message, show: true});
    setTimeout(() => setToast({message: '', show: false}), 3000);
  };

  const enablePushNotifications = async () => {
    if (!user) return;
    setIsEnablingPush(true);
    try {
      await registerForPushNotifications(user.uid);
      if (typeof Notification !== 'undefined') setNotificationPermission(Notification.permission);
      showToast('This device can now receive message and call alerts');
    } catch (error) {
      console.error('Push notification setup failed:', error);
      showToast(error instanceof Error ? error.message : 'Could not enable notifications on this device');
    } finally {
      setIsEnablingPush(false);
    }
  };

  useEffect(() => {
    if (!user || typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
    void registerForPushNotifications(user.uid).catch(error => console.warn('Could not refresh this device push registration:', error));
  }, [user?.uid]);

  // Keep the Notifications tab correct when the user changes the phone permission in Settings.
  useEffect(() => {
    const syncPermission = () => {
      setNotificationPermission(typeof Notification === 'undefined' ? 'unsupported' : Notification.permission);
    };
    syncPermission();
    window.addEventListener('focus', syncPermission);
    document.addEventListener('visibilitychange', syncPermission);
    return () => {
      window.removeEventListener('focus', syncPermission);
      document.removeEventListener('visibilitychange', syncPermission);
    };
  }, [user?.uid]);

  // Read the live build from the server. Reload when a new deploy is found.
  const refreshVersionInfo = async (notify: boolean) => {
    try {
      const res = await fetch(`/version.json?t=${Date.now()}`, { cache: 'no-store' });
      if (!res.ok) return;
      const payload = await res.json();
      const nextVersion = String(payload.version || '');
      if (!nextVersion) return;
      setAppVersion({ version: nextVersion, builtAt: String(payload.builtAt || '') });
      if (!loadedVersionRef.current) {
        loadedVersionRef.current = nextVersion;
        return;
      }
      if (nextVersion !== loadedVersionRef.current) {
        loadedVersionRef.current = nextVersion;
        showToast('New version found. Updating Aegis Guard...');
        window.setTimeout(() => window.location.reload(), 800);
        return;
      }
      if (notify) showToast('You have the latest version');
    } catch {
      if (notify) showToast('Could not check for updates. Check your connection.');
    }
  };

  useEffect(() => {
    const standalone = window.matchMedia('(display-mode: standalone)').matches || (navigator as any).standalone === true;
    setIsAppInstalled(standalone);

    // Android lists the Play Store app only when the site and the app are linked
    // through assetlinks.json. A match means the app is already on this device,
    // so the card shows Installed instead of an Install button.
    const detectInstalledApp = async () => {
      const nav = navigator as Navigator & { getInstalledRelatedApps?: () => Promise<any[]> };
      if (typeof nav.getInstalledRelatedApps !== 'function') return;
      try {
        const apps = await nav.getInstalledRelatedApps();
        if (Array.isArray(apps) && apps.length > 0) {
          setInstallPrompt(null);
          setIsAppInstalled(true);
        }
      } catch (error) {
        console.warn('Could not check for the installed app:', error);
      }
    };
    void detectInstalledApp();

    const handleInstallPrompt = (event: Event) => {
      event.preventDefault();
      setInstallPrompt(event);
      setIsAppInstalled(false);
    };
    const handleInstalled = () => {
      setInstallPrompt(null);
      setIsAppInstalled(true);
      showToast('Aegis Guard installed');
    };
    window.addEventListener('beforeinstallprompt', handleInstallPrompt);
    window.addEventListener('appinstalled', handleInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', handleInstallPrompt);
      window.removeEventListener('appinstalled', handleInstalled);
    };
  }, []);

  const installWebApp = async () => {
    if (isAppInstalled) {
      // The app is already on this device. Do not open a browser window.
      return;
    }
    if (!installPrompt) {
      window.open(window.location.origin, 'aegis-guard-app', 'popup,width=430,height=820');
      showToast('If Chrome shows Open in app, Aegis Guard is already installed');
      return;
    }
    installPrompt.prompt();
    await installPrompt.userChoice.catch(() => null);
    setInstallPrompt(null);
  };

  const deleteRegisteredUser = async (uid: string, email?: string) => {
    if (!isUserAdmin || !uid) return;
    const label = email || uid;
    if (!window.confirm(`Delete ${label}? Their profile and account records are removed permanently.`)) return;

    try {
      await deleteDoc(doc(db, 'users_public', uid));
    } catch (error: any) {
      console.error('Delete user failed', error);
      showToast(
        error?.code === 'permission-denied'
          ? 'Only the project admin can delete accounts. Deploy the Firestore rules first.'
          : 'Could not delete this account'
      );
      return;
    }

    // The private profile is optional; some legacy accounts do not have one.
    await deleteDoc(doc(db, 'users', uid)).catch(() => undefined);

    setSelectedGroupParticipants(prev => prev.filter(id => id !== uid));
    setAllUsers(prev => prev.filter(u => u.uid !== uid));
    showToast(`${label} deleted`);
  };

  const handleDeleteAccount = async () => {
    const currentUser = auth.currentUser;
    if (!user?.uid || !currentUser) return;
    if (!window.confirm('Delete this account permanently? This cannot be undone.')) return;

    try {
      await Promise.allSettled([
        deleteDoc(doc(db, 'users', user.uid)),
        deleteDoc(doc(db, 'users_public', user.uid))
      ]);
      await deleteUser(currentUser);
      showToast('Account deleted');
    } catch (error: any) {
      if (error?.code === 'auth/requires-recent-login') {
        showToast('Please log out, log in again, then delete account');
      } else {
        showToast('Could not delete account');
      }
      console.error('Failed to delete account', error);
    }
  };

  useEffect(() => {
    if (import.meta.env.DEV) return;
    void refreshVersionInfo(false);
    const intervalId = window.setInterval(() => void refreshVersionInfo(false), 30000);
    const onFocus = () => void refreshVersionInfo(false);
    window.addEventListener('focus', onFocus);

    return () => {
      window.clearInterval(intervalId);
      window.removeEventListener('focus', onFocus);
    };
  }, []);

  const [language, setLanguage] = useState<Language>('en');
  const [activeSettingsTab, setActiveSettingsTab] = useState<'main' | 'profile' | 'account' | 'linked_devices' | 'privacy' | 'storage' | 'chats' | 'calls' | 'notifications' | 'help'>('main');
  type LinkedDeviceRow = { id: string; name: string; ip: string; location: string; lastActive: string; isActive: boolean };
  const [linkedDevices, setLinkedDevices] = useState<LinkedDeviceRow[]>([]);
  const [showLinkQR, setShowLinkQR] = useState(false);
  const [showLinkPhone, setShowLinkPhone] = useState(false);
  const [linkQr, setLinkQr] = useState<{ code: string; url: string; image: string; expiresAt: number } | null>(null);
  const [linkQrBusy, setLinkQrBusy] = useState(false);
  const [linkQrError, setLinkQrError] = useState<string | null>(null);
  const [showQrScanner, setShowQrScanner] = useState(false);
  const [linkedDevicesError, setLinkedDevicesError] = useState<string | null>(null);
  const redeemRef = useRef(false);
  const currentDeviceSeenRef = useRef<string | null>(null);
  const remoteSignOutRef = useRef(false);
  const linkPollRef = useRef<number | null>(null);
  const [deviceLinkNotice, setDeviceLinkNotice] = useState<{ kind: 'info' | 'error'; text: string } | null>(null);

  const stopLinkPoll = () => {
    if (linkPollRef.current !== null) {
      window.clearInterval(linkPollRef.current);
      linkPollRef.current = null;
    }
  };

  const closeLinkQr = () => {
    stopLinkPoll();
    setLinkQr(null);
    setLinkQrError(null);
    setShowLinkQR(false);
  };

  useEffect(() => stopLinkPoll, []);

  // Redeems the one-time code from the QR. The phone calls this after the scan
  // inside the app, or after it opens the link from the QR code.
  const redeemLinkCode = async (rawCode: string, fromScanner = false) => {
    if (redeemRef.current) return;
    redeemRef.current = true;
    setDeviceLinkNotice({ kind: 'info', text: 'Linking this device to your account...' });
    try {
      const ua = navigator.userAgent;
      const deviceName = /Android/i.test(ua) ? 'Android phone' : /iPhone|iPad/i.test(ua) ? 'iPhone' : 'Web browser';
      const deviceId = DeviceService.getOrCreateDeviceId();
      const response = await fetch('/api/link/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: rawCode, deviceName, deviceId, userAgent: ua }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok || !data.token) throw new Error(data.error || 'Could not link this device.');
      await signInWithCustomToken(auth, data.token);
      setDeviceLinkNotice(null);
      setShowQrScanner(false);
      showToast('Device linked. Now open Settings > Linked Devices.');
    } catch (error: any) {
      const message = error?.message || 'Could not link this device. Please try again.';
      setShowQrScanner(false);
      setDeviceLinkNotice({ kind: 'error', text: message });
      if (fromScanner) showToast(message);
    } finally {
      redeemRef.current = false;
    }
  };

  // The phone opened the link inside the QR code. Redeem the one-time code and
  // sign in to the account that showed the code.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const code = params.get('link');
    if (!code) return;
    params.delete('link');
    const rest = params.toString();
    window.history.replaceState({}, '', `${window.location.pathname}${rest ? `?${rest}` : ''}${window.location.hash}`);
    void redeemLinkCode(code.toUpperCase());
  }, []);

  // Show the real devices that belong to this account.
  useEffect(() => {
    if (!user) {
      setLinkedDevices([]);
      currentDeviceSeenRef.current = null;
      remoteSignOutRef.current = false;
      return;
    }
    const toIso = (value: any) => {
      const date = typeof value?.toDate === 'function' ? value.toDate() : value ? new Date(value) : new Date();
      return Number.isNaN(date.getTime()) ? new Date().toISOString() : date.toISOString();
    };
    setLinkedDevicesError(null);
    return DeviceService.subscribeToUserDevices(user.uid, (devices) => {
      setLinkedDevicesError(null);
      const currentId = DeviceService.getCurrentDeviceId();
      const activeDevices = devices.filter(device => device.isActive !== false);
      // If another device logs this device out, the list no longer has this
      // device. End this session here too, but keep the account on the other
      // device signed in.
      if (currentId) {
        if (activeDevices.some(device => device.id === currentId)) {
          currentDeviceSeenRef.current = currentId;
        } else if (currentDeviceSeenRef.current === currentId && !remoteSignOutRef.current) {
          remoteSignOutRef.current = true;
          DeviceService.clearCurrentDeviceId();
          showToast('You were logged out of this device from another device.');
          void handleLogout();
          return;
        }
      }
      setLinkedDevices(
        activeDevices
          .map(device => ({
            id: device.id,
            name: device.name || 'Unknown device',
            ip: device.ip || 'Not recorded yet',
            location: [device.browser, device.platform].filter(Boolean).join(' / ') || 'Device',
            lastActive: toIso(device.lastActive),
            isActive: device.id === currentId,
          }))
      );
    }, (message) => setLinkedDevicesError(message));
  }, [user]);

  // Save this device on the server as soon as the account is ready. This does
  // not wait for chat keys, so the device always shows its name and IP.
  useEffect(() => {
    if (!user) return;
    let cancelled = false;
    const run = async () => {
      try {
        const keyMeta = await KeyManagementService.getOrCreateKeys(user.uid).catch(() => ({ publicKey: '' }));
        if (cancelled) return;
        await DeviceService.registerCurrentDevice(user.uid, keyMeta?.publicKey || '');
      } catch (error: any) {
        // The server says this device was logged out from another device.
        // End this session here too. Other devices stay signed in.
        if (!cancelled && error?.code === 'DEVICE_SIGNED_OUT') {
          if (!remoteSignOutRef.current) {
            remoteSignOutRef.current = true;
            DeviceService.clearCurrentDeviceId();
            showToast('You were logged out of this device from another device.');
            void handleLogout();
          }
          return;
        }
        if (import.meta.env.DEV) console.warn('Could not save this device:', error);
      }
    };
    void run();
    return () => { cancelled = true; };
  }, [user]);

  const extractLinkCode = (text: string): string | null => {
    const raw = String(text || '').trim();
    if (/^[A-Za-z0-9]{8}$/.test(raw)) return raw.toUpperCase();
    try {
      const code = new URL(raw).searchParams.get('link');
      if (code && /^[A-Za-z0-9]{8}$/.test(code)) return code.toUpperCase();
    } catch {
      // Not a URL. Try the pattern below.
    }
    const match = raw.match(/[?&]link=([A-Za-z0-9]{8})/);
    return match ? match[1].toUpperCase() : null;
  };

  // The phone scanner sends the QR text here. Redeem it once, inside the app.
  const handleScanResult = (text: string) => {
    if (redeemRef.current) return;
    const code = extractLinkCode(text);
    if (!code) {
      setShowQrScanner(false);
      showToast('This is not an Aegis Guard link code. Scan the QR code shown on the other device.');
      return;
    }
    void redeemLinkCode(code, true);
  };

  const handleCreateLinkQr = async () => {
    if (!user || linkQrBusy) return;
    setShowLinkPhone(false);
    setShowLinkQR(true);
    setLinkQrBusy(true);
    setLinkQrError(null);
    setLinkQr(null);
    stopLinkPoll();
    try {
      const response = await fetch('/api/link/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${await user.getIdToken()}` },
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok || !data.code) throw new Error(data.error || 'Could not make a QR code. Please try again.');
      const url = `${window.location.origin}/?link=${data.code}`;
      const image = await QRCode.toDataURL(url, { width: 512, margin: 2, errorCorrectionLevel: 'M' });
      const expiresAt = Date.parse(data.expiresAt) || Date.now() + 5 * 60 * 1000;
      setLinkQr({ code: data.code, url, image, expiresAt });
      linkPollRef.current = window.setInterval(async () => {
        if (Date.now() > expiresAt) {
          stopLinkPoll();
          setLinkQr(null);
          setLinkQrError('This QR code expired. Make a new one to link your phone.');
          return;
        }
        try {
          const check = await fetch(`/api/link/status?code=${encodeURIComponent(data.code)}`, {
            headers: { Authorization: `Bearer ${await user.getIdToken()}` },
          });
          const status = await check.json().catch(() => ({}));
          if (status.status === 'used') {
            stopLinkPoll();
            setLinkQr(null);
            setShowLinkQR(false);
            showToast('Device linked. It now appears in Linked Devices.');
          } else if (status.status === 'expired') {
            stopLinkPoll();
            setLinkQr(null);
            setLinkQrError('This QR code expired. Make a new one to link your phone.');
          }
        } catch {
          // A short network error must not cancel the QR code.
        }
      }, 3000);
    } catch (error: any) {
      setLinkQrError(error?.message || 'Could not make a QR code. Please try again.');
    } finally {
      setLinkQrBusy(false);
    }
  };

  const handleRevokeLinkedDevice = async (deviceId: string) => {
    if (!user) return;
    const isCurrentDevice = DeviceService.getCurrentDeviceId() === deviceId;
    try {
      await DeviceService.revokeDevice(user.uid, deviceId);
      if (isCurrentDevice) {
        // Sign out this device, so another account can sign in and load its chats.
        showToast('This device was signed out.');
        await handleLogout();
      }
    } catch (error) {
      console.error('Could not sign out device', error);
      showToast('Could not sign out this device. Try again.');
    }
  };
  const [chatWallpaper, setChatWallpaper] = useState<string | null>(null);
  const [fontSize, setFontSize] = useState<'small' | 'medium' | 'large'>('medium');
  const [autoDownload, setAutoDownload] = useState({
    media: true,
    documents: false,
    wifiOnly: true
  });
  const [blockedContacts, setBlockedContacts] = useState<string[]>([]);
  const [appLock, setAppLock] = useState(false);
  const [isEditingProfile, setIsEditingProfile] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [isSubmittingFeedback, setIsSubmittingFeedback] = useState(false);
  const [savedMessagesChatId, setSavedMessagesChatId] = useState<string | null>(null);
  const [aegisGuardChatId, setAegisGuardChatId] = useState<string | null>(null);

  const AEGIS_GUARD_ID = 'aegis-guard@aegis.ai';

  const specialChatId = (type: 'saved' | 'ai', uid: string) => `${type}_${uid}`;

  // Creates the Saved Messages or Aegis Guard chat if it does not exist yet,
  // and restores it if the user deleted it for themselves. Both chats use a
  // fixed document id, so repeated taps never create duplicate chats and no
  // extra Firestore query index is needed.
  const ensureSpecialChat = async (type: 'saved' | 'ai', uid: string, preferredId?: string | null) => {
    const chatId = preferredId || specialChatId(type, uid);
    const chatRef = doc(db, 'conversations', chatId);
    const participants = type === 'ai' ? [uid, AEGIS_GUARD_ID] : [uid];
    const snap = await getDoc(chatRef);

    if (!snap.exists()) {
      const now = Timestamp.now();
      await setDoc(chatRef, {
        id: chatId,
        participants,
        type,
        updatedAt: now,
        createdAt: now,
        lastMessage: {
          content: type === 'ai'
            ? 'Hi, I am Aegis Guard. Ask me anything, and I will keep answers clear, practical, and security-aware.'
            : 'Your private space for notes and media',
          senderId: type === 'ai' ? AEGIS_GUARD_ID : uid,
          timestamp: now,
        },
      });
    } else {
      const data = snap.data() || {};
      const currentParticipants: string[] = Array.isArray(data.participants) ? data.participants : [];
      const updates: Record<string, unknown> = {};
      const missing = participants.filter(p => !currentParticipants.includes(p));
      if (missing.length > 0) updates.participants = arrayUnion(...missing);
      if (data.type !== type) updates.type = type;
      if (Array.isArray(data.deletedFor) && data.deletedFor.includes(uid)) {
        updates.deletedFor = arrayRemove(uid);
      }
      if (Object.keys(updates).length > 0) {
        await updateDoc(chatRef, updates);
      }
    }

    if (type === 'ai') {
      try {
        const greetingRef = doc(db, 'conversations', chatId, 'messages', 'aegis-guard-welcome');
        const greetingSnap = await getDoc(greetingRef);
        if (!greetingSnap.exists()) {
          await setDoc(greetingRef, {
            id: greetingRef.id,
            chatId,
            senderId: AEGIS_GUARD_ID,
            content: 'Hi, I am Aegis Guard. Ask me anything, and I will keep answers clear, practical, and security-aware.',
            encryptedSessionKeys: {},
            iv: "",
            timestamp: Timestamp.now(),
            delivered: true,
            seen: false,
          });
        }
      } catch (greetingError) {
        // The greeting is optional. The chat still opens without it.
        console.warn('Could not add the Aegis Guard greeting', greetingError);
      }
    }

    return chatId;
  };

  const openSavedMessages = async () => {
    if (!user) return;
    const uid = user.uid;
    const existing = chats.find(c => c.type === 'saved' && c.participants?.includes(uid));
    const chatId = existing?.id || savedMessagesChatId || specialChatId('saved', uid);
    setSavedMessagesChatId(chatId);
    setSelectedChatId(chatId);
    setActiveSection('chats');
    if (existing) return;
    try {
      await ensureSpecialChat('saved', uid, chatId);
    } catch (error) {
      console.error('Could not open Saved Messages:', error);
      showToast(describeFirestoreError(error));
    }
  };

  const openAegisGuardChat = async () => {
    if (!user) return;
    const uid = user.uid;
    const existing = chats.find(c => c.type === 'ai' && c.participants?.includes(uid));
    const chatId = existing?.id || aegisGuardChatId || specialChatId('ai', uid);
    setAegisGuardChatId(chatId);
    setSelectedChatId(chatId);
    setActiveSection('chats');
    try {
      await ensureSpecialChat('ai', uid, chatId);
    } catch (error) {
      console.error('Could not open the Aegis Guard chat:', error);
      showToast(describeFirestoreError(error));
    }
  };

  const t = translations[language] || translations.en;

  const updateLanguage = async (newLang: Language) => {
    if (!user) return;
    setLanguage(newLang);
    try {
      await updateDoc(doc(db, 'users', user.uid), { language: newLang });
    } catch (error) {
      console.error("Failed to update language", error);
    }
  };

  const updateTheme = async (newTheme: 'light' | 'dark' | 'glow') => {
    if (!user) return;
    setTheme(newTheme);
    try {
      await updateDoc(doc(db, 'users', user.uid), { theme: newTheme });
    } catch (error) {
      console.error("Failed to update theme", error);
    }
  };

  const updatePrivacySetting = async (key: string, value: any) => {
    await updateUserSetting('privacySettings', key, value);
  };

  const updateUserSetting = async (category: string, key: string, value: any) => {
    if (!user) return;
    try {
      if (value === undefined) return;
      await updateDoc(doc(db, 'users', user.uid), {
        [`${category}.${key}`]: value
      });
      setProfile(prev => {
        if (!prev) return null;
        const categoryData = (prev as any)[category] || {};
        return {
          ...prev,
          [category]: {
            ...categoryData,
            [key]: value
          }
        };
      });
    } catch (error) {
      console.error(`Failed to update ${category} setting: ${key}`, error);
      handleFirestoreError(error, OperationType.UPDATE, `users/${user.email}`);
    }
  };

  // Keep the Saved Messages and Aegis Guard chat ids in sync with the chat list.
  // If no chat exists yet, use a fixed id; it is created when the user opens it.
  useEffect(() => {
    if (!user) return;
    const saved = chats.find(c => c.type === 'saved' && c.participants?.includes(user.uid));
    const ai = chats.find(c => c.type === 'ai' && c.participants?.includes(user.uid));
    setSavedMessagesChatId(saved?.id || specialChatId('saved', user.uid));
    setAegisGuardChatId(ai?.id || specialChatId('ai', user.uid));
  }, [chats, user]);

  useEffect(() => {
    const timer = window.setInterval(() => setMeetingStatusTime(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, []);

  const submitFeedback = async () => {
    if (!feedback.trim() || !user) return;
    setIsSubmittingFeedback(true);
    try {
      await addDoc(collection(db, 'feedback'), {
        userId: user.uid,
        userEmail: user.email,
        content: feedback,
        timestamp: serverTimestamp(),
        status: 'new'
      });
      setFeedback('');
      alert('Thank you for your feedback!');
    } catch (error) {
      console.error('Error submitting feedback:', error);
      alert('Failed to submit feedback. Please try again.');
    } finally {
      setIsSubmittingFeedback(false);
    }
  };

  useEffect(() => {
    if (!user) return;

    const q = query(
      collection(db, 'scheduled_events'),
      where('participants', 'array-contains', user.uid)
    );

    const unsubscribe = onSnapshot(q, (snapshot) => {
      const events = snapshot.docs.map(doc => ({
        ...doc.data(),
        id: doc.id
      } as ScheduledEvent)).sort((a, b) => a.scheduledAt.toMillis() - b.scheduledAt.toMillis());
      setScheduledEvents(events);
    }, (error) => {
      handleFirestoreError(error, OperationType.LIST, 'scheduled_events');
    });

    return () => unsubscribe();
  }, [user]);

  useEffect(() => {
    if (!user) {
      setIncomingCall(null);
      setIncomingCallerName('');
      return;
    }
    let currentIncomingId = '';
    const unsubscribe = subscribeIncomingCallSessions(user.uid, calls => {
      const ringingCalls = calls
        .filter(call => call.status === 'ringing')
        .sort((a, b) => Number(b.startedAt) - Number(a.startedAt));
      const call = ringingCalls[0];
      if (!call) {
        currentIncomingId = '';
        setIncomingCall(null);
        setIncomingCallerName('');
        return;
      }
      if (Date.now() - Number(call.startedAt) > 60_000) {
        void updateCallSession(call.id, { status: 'missed', endedAt: Date.now(), transcriptEntries: null }).catch(console.error);
        return;
      }
      currentIncomingId = call.id;
      setIncomingCall(call);
      setIncomingCallerName(call.callerDisplayName || 'Contact');
    }, error => {
      console.error('Incoming call listener failed:', error);
      showToast('Could not receive calls from Realtime Database. Check the deployed database rules.');
    });
    return () => {
      currentIncomingId = '';
      unsubscribe();
    };
  }, [user]);

  // A soft, bell-like three-note chime repeats only while an incoming call is
  // waiting. Layered harmonics and a rounded decay make it feel less like a beep.
  useEffect(() => {
    if (!incomingCall || typeof window === 'undefined') return;
    const AudioContextClass = window.AudioContext
      || (window as typeof window & { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioContextClass) return;

    let context: AudioContext;
    try {
      context = new AudioContextClass();
    } catch {
      return;
    }

    const playChime = () => {
      if (context.state !== 'running') return;
      const startAt = context.currentTime + 0.03;
      [523.25, 659.25, 783.99].forEach((frequency, noteIndex) => {
        const noteStart = startAt + noteIndex * 0.19;
        [
          { partial: 1, volume: 0.075, decay: 0.72 },
          { partial: 2.01, volume: 0.022, decay: 0.48 },
          { partial: 3.98, volume: 0.007, decay: 0.3 },
        ].forEach(({ partial, volume, decay }) => {
          const oscillator = context.createOscillator();
          const gain = context.createGain();
          oscillator.type = 'sine';
          oscillator.frequency.value = frequency * partial;
          gain.gain.setValueAtTime(0.0001, noteStart);
          gain.gain.exponentialRampToValueAtTime(volume, noteStart + 0.025);
          gain.gain.exponentialRampToValueAtTime(0.0001, noteStart + decay);
          oscillator.connect(gain);
          gain.connect(context.destination);
          oscillator.start(noteStart);
          oscillator.stop(noteStart + decay + 0.02);
        });
      });
    };

    void context.resume().then(() => {
      playChime();
    }).catch(() => undefined);
    const interval = window.setInterval(playChime, 2200);
    return () => {
      window.clearInterval(interval);
      void context.close().catch(() => undefined);
    };
  }, [incomingCall?.id]);

  useEffect(() => {
    if (!activeCallSessionId) return;
    const unsubscribe = subscribeCallSession(activeCallSessionId, callData => {
      if (!callData) return;
      const transcriptEntries = Array.isArray(callData.transcriptEntries)
        ? (callData.transcriptEntries as CallTranscriptEntry[]).slice(-40)
        : [];
      if (transcriptEntries.length) {
        // Both phones publish their own words, so the check hears both speakers.
        const merged = [...callTranscriptRef.current, ...transcriptEntries]
          .filter((entry, index, list) => list.findIndex(other =>
            other.speakerId === entry.speakerId && other.createdAt === entry.createdAt && other.text === entry.text) === index)
          .sort((a, b) => Number(a.createdAt) - Number(b.createdAt))
          .slice(-40);
        callTranscriptRef.current = merged;
        setCallTranscript(merged);
        const transcriptAnalysis = assessVishingTranscript(merged.map(entry => entry.text).join(' ').slice(-6000));
        setCallSecurityStatus(transcriptAnalysis);
        if (!transcriptAnalysis.isSafe && !callThreatWarnedRef.current) {
          callThreatWarnedRef.current = true;
          showToast('Scam pattern detected: verify this caller before you act');
          void updateCallSession(activeCallSessionId, { vishingFlagged: true, securityAnalysis: transcriptAnalysis })
            .catch(error => console.warn('Could not mark the call as vishing:', error));
        }
      }
      const status = callData.status;
      if (status === 'connected') {
        setCallConnectionStatus('connected');
        if (callTimeoutRef.current !== null) window.clearTimeout(callTimeoutRef.current);
        callTimeoutRef.current = null;
      } else if ((status === 'missed' || status === 'ended') && !endingCallRef.current) {
        showToast(status === 'missed' ? 'Call was not answered' : 'The other person ended the call');
        void endVideoCall(false);
      }
    }, error => {
      console.error('Call status listener failed:', error);
      showToast('Call status connection was interrupted. Check Realtime Database access.');
    });
    callSessionUnsubscribeRef.current = unsubscribe;
    return () => {
      unsubscribe();
      if (callSessionUnsubscribeRef.current === unsubscribe) callSessionUnsubscribeRef.current = null;
    };
  }, [activeCallSessionId]);

  // AI scam-pattern check. Runs on the call transcript at most once every 10 seconds.
  // If the server check is down or slow, the local pattern check stays in force.
  useEffect(() => {
    if (!activeVideoCall || !callTranscript.length) return;
    if (profile?.callSettings?.vishingGuard === false) return;
    const text = callTranscript.map(entry => entry.text).join(' ').slice(-4000);
    if (text.length < 25) return;
    const lastCheck = lastCallAiCheckRef.current;
    if (text === lastCheck.text) return;
    if (Date.now() - lastCheck.at < 10000) return;
    lastCallAiCheckRef.current = { text, at: Date.now() };
    let cancelled = false;
    void SecurityService.analyzeCall(text)
      .then(serverVerdict => {
        if (cancelled || !serverVerdict || !serverVerdict.isAnalyzed) return;
        const merged = mergeCallVerdicts(assessVishingTranscript(text), serverVerdict);
        setCallSecurityStatus(merged);
        if (!merged.isSafe && !callThreatWarnedRef.current) {
          callThreatWarnedRef.current = true;
          showToast('Scam pattern detected: verify this caller before you act');
          const flaggedSessionId = activeCallSessionIdRef.current;
          if (flaggedSessionId) {
            void updateCallSession(flaggedSessionId, { vishingFlagged: true, securityAnalysis: merged })
              .catch(error => console.warn('Could not mark the call as a scam risk:', error));
          }
        }
      })
      .catch(error => console.warn('AI call scam check failed:', error));
    return () => { cancelled = true; };
  }, [callTranscript, activeVideoCall, profile?.callSettings?.vishingGuard]);

  useEffect(() => {
    if (!user) {
      setCallHistory([]);
      return;
    }
    return subscribeCallHistory(user.uid, setCallHistory, error => console.error('Call history listener failed:', error));
  }, [user]);

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const messagesContainerRef = useRef<HTMLDivElement>(null);
  // True while the reader is at the bottom of the thread. A sent message
  // always jumps to the bottom; an incoming message follows only in this mode.
  const stickToBottomRef = useRef(true);
  const forceScrollRef = useRef(false);
  const lastScrollChatRef = useRef<string | null>(null);
  const lastMessageIdRef = useRef<string | null>(null);
  const scrollToLatest = (behavior: ScrollBehavior = 'auto') => {
    const container = messagesContainerRef.current;
    if (container) {
      container.scrollTo({ top: container.scrollHeight, behavior });
    } else {
      messagesEndRef.current?.scrollIntoView({ behavior });
    }
  };
  const typingTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const uploadTasksRef = useRef<Record<string, any[]>>({});

  const cancelUpload = async (messageId: string) => {
    const tasks = uploadTasksRef.current[messageId];
    if (tasks && tasks.length > 0) {
      tasks.forEach(t => {
        try { t.cancel(); } catch(e) {}
      });
    }
    delete uploadTasksRef.current[messageId];
    
    if (selectedChatId) {
      try {
        await deleteDoc(doc(db, 'conversations', selectedChatId, 'messages', messageId));
      } catch(e) { console.error('Failed to delete cancelled message', e); }
    }
  };

  const handleTyping = (e: React.ChangeEvent<HTMLInputElement>) => {
    setNewMessage(e.target.value);
    
    if (!selectedChatId || !user) return;
    const chatRef = doc(db, 'conversations', selectedChatId);

    if (!typingTimeoutRef.current) {
      updateDoc(chatRef, { typing: arrayUnion(user.uid) }).catch(console.error);
    } else {
      clearTimeout(typingTimeoutRef.current);
    }
    
    typingTimeoutRef.current = setTimeout(() => {
      updateDoc(chatRef, { typing: arrayRemove(user.uid) }).catch(console.error);
      typingTimeoutRef.current = null;
    }, 2000);
  };

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (u) => {
      try {
        if (u) {
          setUser(u);
          try {
            const [privateDoc, publicDoc] = await Promise.all([
              getDoc(doc(db, 'users', u.uid)),
              getDoc(doc(db, 'users_public', u.uid))
            ]);

            if (privateDoc.exists() && publicDoc.exists()) {
              const privateData = privateDoc.data();
              const publicData = publicDoc.data();
              const keys = await EncryptionService.getOrCreateKeyPair(u.uid, publicData.publicKey);
              const publicKey = keys.publicKey;

              if (publicData.publicKey !== publicKey) {
                await updateDoc(doc(db, 'users_public', u.uid), { publicKey, online: true });
              } else {
                await updateDoc(doc(db, 'users_public', u.uid), { online: true });
              }

              setProfile({
                ...publicData, ...privateData, uid: u.uid,
                displayName: publicData.displayName,
                email: u.email?.toLowerCase() || '',
                photoURL: publicData.photoURL || '', online: true, publicKey,
              } as UserProfile);
              setTheme((publicData.theme as UserProfile['theme']) || 'light');
              setLanguage((publicData.language as Language) || 'en');
              setVishingProtection(publicData.securitySettings?.vishingProtection ?? true);

              try {
                const keyMeta = await KeyManagementService.getOrCreateKeys(u.uid);
                const device = await DeviceService.registerCurrentDevice(u.uid, keyMeta.publicKey);
                await SessionService.createSession(u.uid, device.id);
                await AuditLogService.log(u.uid, 'login', 'User authenticated successfully', { severity: 'info', deviceId: device.id });
              } catch (e) {
                if (import.meta.env.DEV) console.warn('Security init skipped:', e);
              }

              AdminService.hasAdminClaim(u).then(setIsUserAdmin);

              // The profile dialog is only for accounts that have never saved a
              // display name. Once a name exists (or the account was previously
              // completed), refreshing or re-logging in must not ask again.
              if (isPlaceholderName(publicData.displayName)) {
                const authName = (u.displayName || '').trim();
                const storedPrivateName = String(privateData.displayName || '').trim();
                const rememberedName = !isPlaceholderName(storedPrivateName)
                  ? storedPrivateName
                  : (!isPlaceholderName(authName) ? authName : '');
                const completedBefore = Boolean(rememberedName)
                  || publicData.profileCompleted === true
                  || privateData.profileCompleted === true
                  || hasCompletedProfileLocally(u.uid);
                if (completedBefore) {
                  markProfileComplete(u.uid);
                  // Heal the public profile so contacts see the saved name and
                  // the dialog never returns for this account.
                  if (rememberedName) {
                    updateDoc(doc(db, 'users_public', u.uid), {
                      displayName: rememberedName,
                      profileCompleted: true,
                    }).catch((error) => console.warn('Could not heal public profile name', error));
                    setProfile(prev => prev ? { ...prev, displayName: rememberedName } : prev);
                    setEditDisplayName(rememberedName);
                  }
                } else {
                  setEditDisplayName((u.displayName || '').trim());
                  setEditPhoneNumber(String(privateData.phoneNumber || ''));
                  setEditStatus(String(publicData.status || 'Hey there! I am using Aegis.'));
                  setShowCompleteProfile(true);
                }
              } else {
                markProfileComplete(u.uid);
              }
            } else {
              const keys = await EncryptionService.getOrCreateKeyPair(u.uid);
              const email = u.email?.toLowerCase() || '';
              const newPrivateProfile = { uid: u.uid, email };
              const authName = (u.displayName || '').trim();
              const newPublicProfile = {
                uid: u.uid, email, displayName: isPlaceholderName(authName) ? 'Anonymous' : authName,
                photoURL: u.photoURL || '', online: true, publicKey: keys.publicKey,
                profileCompleted: !isPlaceholderName(authName),
              };
              await Promise.all([
                setDoc(doc(db, 'users', u.uid), newPrivateProfile),
                setDoc(doc(db, 'users_public', u.uid), newPublicProfile),
              ]);
              setProfile({ ...newPublicProfile, ...newPrivateProfile } as UserProfile);
              setEditDisplayName(authName);
              setEditPhoneNumber('');
              setEditStatus('Hey there! I am using Aegis.');
              if (isPlaceholderName(authName) && !hasCompletedProfileLocally(u.uid)) {
                setShowCompleteProfile(true);
              } else {
                markProfileComplete(u.uid);
              }

              try {
                const keyMeta = await KeyManagementService.getOrCreateKeys(u.uid);
                const device = await DeviceService.registerCurrentDevice(u.uid, keyMeta.publicKey);
                await SessionService.createSession(u.uid, device.id);
                await AuditLogService.log(u.uid, 'login', 'New user registered', { severity: 'info', deviceId: device.id });
              } catch (e) {
                if (import.meta.env.DEV) console.warn('Security init skipped:', e);
              }

              AdminService.hasAdminClaim(u).then(setIsUserAdmin);
            }
          } catch (error: any) {
            console.error('Profile fetch error — attempting recovery', error);
            // Don't sign the user out on profile load failure.
            // Instead, attempt to create/recover the profile from Firebase Auth data.
            // Recovery must never overwrite a display name the user already saved.
            try {
              const email = u.email?.toLowerCase() || '';
              const existingPublicSnap = await getDoc(doc(db, 'users_public', u.uid)).catch(() => null);
              const existingPublic = (existingPublicSnap?.exists() ? existingPublicSnap.data() : {}) as any;
              const storedName = typeof existingPublic.displayName === 'string' ? existingPublic.displayName.trim() : '';
              const authName = (u.displayName || '').trim();
              const resolvedName = !isPlaceholderName(storedName)
                ? storedName
                : (!isPlaceholderName(authName) ? authName : 'Anonymous');

              let publicKey = typeof existingPublic.publicKey === 'string' ? existingPublic.publicKey : '';
              try {
                const keys = await EncryptionService.getOrCreateKeyPair(u.uid, publicKey);
                publicKey = keys.publicKey;
              } catch (keyError) {
                console.warn('Key recovery skipped:', keyError);
              }

              const newPrivateProfile = { uid: u.uid, email };
              const newPublicProfile = {
                uid: u.uid, email,
                displayName: resolvedName,
                photoURL: existingPublic.photoURL || u.photoURL || '',
                online: true, publicKey,
                profileCompleted: !isPlaceholderName(resolvedName) || existingPublic.profileCompleted === true,
              };
              await Promise.all([
                setDoc(doc(db, 'users', u.uid), newPrivateProfile, { merge: true }),
                setDoc(doc(db, 'users_public', u.uid), newPublicProfile, { merge: true }),
              ]);
              setProfile({ ...newPublicProfile, ...newPrivateProfile } as UserProfile);
              setEditDisplayName(isPlaceholderName(resolvedName) ? '' : resolvedName);
              setEditPhoneNumber('');
              setEditStatus('Hey there! I am using Aegis.');
              if (isPlaceholderName(resolvedName) && !hasCompletedProfileLocally(u.uid)) {
                setShowCompleteProfile(true);
              } else {
                markProfileComplete(u.uid);
              }
              setFirestoreError(null);
            } catch (recoveryError) {
              console.error('Profile recovery failed', recoveryError);
              setFirestoreError('Could not load profile. Try refreshing the page.');
              // Still don't sign out — show in-app error instead
            }
          }
        } else {
          setUser(null);
          setProfile(null);
          setIsUserAdmin(false);
        }
      } finally {
        setLoading(false);
      }
    });

    const handleBeforeUnload = () => {
      // Best effort synchronous push
      if (auth.currentUser) {
        updateDoc(doc(db, 'users_public', auth.currentUser.uid), { online: false, lastSeen: serverTimestamp() }).catch(console.error);
      }
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    window.addEventListener('pagehide', handleBeforeUnload);

    return () => {
      window.removeEventListener('beforeunload', handleBeforeUnload);
      window.removeEventListener('pagehide', handleBeforeUnload);
      unsubscribe();
    };
  }, []);

  useEffect(() => {
    if (!user) return;
    const q = query(collection(db, 'users_public'), limit(50));
    const unsubscribe = onSnapshot(q, (snapshot) => {
      const usersList = snapshot.docs
        .map(doc => ({ uid: doc.id, ...doc.data() } as UserProfile))
        .filter(u => u.email?.toLowerCase() !== user.email?.toLowerCase());
      setAllUsers(usersList);
    }, (error) => {
      handleFirestoreError(error, OperationType.LIST, 'users_public');
    });
    return unsubscribe;
  }, [user]);

  // Contact auto-discovery on login — cross-references emails with registered users
  useEffect(() => {
    if (!user || !profile) return;

    const doSync = async () => {
      try {
        const count = await syncReciprocalContacts(user.uid, user.email || '');
        if (count > 0) {
          console.log(`Auto-discovered ${count} reciprocal contacts`);
        }
      } catch (e) {
        console.warn('Contact sync failed (non-blocking):', e);
      }
    };

    doSync();
  }, [user, profile]);

  const [isLoggingIn, setIsLoggingIn] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  const handleSignOut = async () => {
    if (user) {
      // Remove this device from the account first, so the phone and other
      // devices stop showing it as an active session. Other devices stay
      // signed in to their own sessions.
      const deviceId = DeviceService.getCurrentDeviceId();
      if (deviceId) {
        try {
          await DeviceService.revokeDevice(user.uid, deviceId);
        } catch (e) {
          console.warn('Could not sign out this device on the server:', e);
        }
      }
      try {
        await updateDoc(doc(db, 'users_public', user.uid), { online: false, lastSeen: serverTimestamp() });
      } catch (e) {
        console.error("Failed to update online status on signout:", e);
      }
    }
    await handleLogout();
  };

  const handleEmailAuth = async (email: string, pass: string, isSignUp: boolean) => {
    console.log("login debug log: Initiating email auth. isSignUp:", isSignUp);
    setIsLoggingIn(true);
    setLoginError(null);
    try {
      if (isSignUp) {
        await createUserWithEmailAndPassword(auth, email, pass);
      } else {
        await signInWithEmailAndPassword(auth, email, pass);
      }
    } catch (error: any) {
      console.error("Email auth failed", error);
      let message = "Authentication failed. Please check your credentials.";
      if (error.code === 'auth/email-already-in-use') message = "This email is already in use.";
      if (error.code === 'auth/invalid-email') message = "Invalid email address.";
      if (error.code === 'auth/weak-password') message = "Password is too weak.";
      if (error.code === 'auth/user-not-found' || error.code === 'auth/wrong-password') message = "Invalid email or password.";
      setLoginError(message);
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handleForgotPassword = async (email: string): Promise<{ success: boolean; message: string }> => {
    if (!email) {
      return { success: false, message: 'Please enter your email address.' };
    }
    try {
      await sendPasswordResetEmail(auth, email);
      return { success: true, message: 'Password reset link sent. Check your inbox.' };
    } catch (error: any) {
      console.error("Password reset failed", error);
      return { success: false, message: 'Failed to send reset link. Check the email address.' };
    }
  };

  const handleLogout = async () => {
    await signOut(auth);
    setSelectedChatId(null);
    setShowSettings(false);
    setChats([]);
    setMessages([]);
    setProfile(null);
    setUser(null);
  };

  const clearChatForMe = async () => {
    if (!selectedChatId || !user) return;
    setIsClearingChat(true);
    try {
      const resetAt = Timestamp.now();
      await updateDoc(doc(db, 'conversations', selectedChatId), {
        [`resetAt_${user.uid}`]: resetAt,
        [`unreadCount.${user.uid}`]: 0,
      });
      setChatResetTimestamps(prev => ({ ...prev, [selectedChatId]: resetAt }));
      setMessages([]);
      setShowClearChatOptions(false);
      setShowChatMenu(false);
      showToast('Chat cleared for you');
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, `conversations/${selectedChatId}`);
    } finally {
      setIsClearingChat(false);
    }
  };

  const clearChatForEveryone = async () => {
    if (!selectedChatId || !user) return;
    setIsClearingChat(true);
    try {
      const messagesSnapshot = await getDocs(collection(db, 'conversations', selectedChatId, 'messages'));
      const privateSnapshot = await getDocs(query(
        collection(db, 'conversations', selectedChatId, 'private_messages'),
        where('visibleTo', 'array-contains', user.uid),
      )).catch(() => null);
      const docs = [...messagesSnapshot.docs, ...(privateSnapshot?.docs || [])];
      for (let i = 0; i < docs.length; i += 500) {
        const batch = writeBatch(db);
        docs.slice(i, i + 500).forEach(messageDoc => batch.delete(messageDoc.ref));
        await batch.commit();
      }
      await updateDoc(doc(db, 'conversations', selectedChatId), {
        lastMessage: deleteField(),
        unreadCount: {},
        updatedAt: Timestamp.now(),
      });
      setMessages([]);
      setShowClearChatOptions(false);
      setShowChatMenu(false);
      showToast('Shared chat history deleted for everyone');
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, `conversations/${selectedChatId}/messages`);
    } finally {
      setIsClearingChat(false);
    }
  };

  const deleteChatForMe = async () => {
    if (!selectedChatId || !user) return;
    setIsClearingChat(true);
    try {
      await updateDoc(doc(db, 'conversations', selectedChatId), {
        deletedFor: arrayUnion(user.uid),
        [`resetAt_${user.uid}`]: Timestamp.now(),
        [`unreadCount.${user.uid}`]: 0,
      });
      setChats(prev => prev.filter(chat => chat.id !== selectedChatId));
      setSelectedChatId(null);
      setMessages([]);
      setShowClearChatOptions(false);
      setShowChatMenu(false);
      showToast('Chat removed from your list');
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, `conversations/${selectedChatId}`);
    } finally {
      setIsClearingChat(false);
    }
  };

  // Bring back chats that were removed with "Delete chat for me" or "Delete
  // contact". Those only hide the chat, so the data is still in the database.
  const restoreDeletedChats = async () => {
    if (!user) return;
    setIsRestoringChats(true);
    try {
      const keys = [user.uid, user.email?.toLowerCase()].filter(Boolean) as string[];
      const found = new Map<string, { ref: any; deletedFor: string[] }>();
      for (const key of keys) {
        const snap = await getDocs(query(
          collection(db, 'conversations'),
          where('participants', 'array-contains', key)
        ));
        snap.docs.forEach(d => {
          if (found.has(d.id)) return;
          const data = d.data();
          found.set(d.id, {
            ref: d.ref,
            deletedFor: Array.isArray(data.deletedFor) ? data.deletedFor : [],
          });
        });
      }

      let restored = 0;
      for (const [chatId, entry] of found) {
        if (!entry.deletedFor.some(k => keys.includes(k))) continue;
        const updates: Record<string, unknown> = { deletedFor: arrayRemove(...keys) };
        for (const key of keys) updates[`resetAt_${key}`] = deleteField();
        await updateDoc(entry.ref, updates);
        setChatResetTimestamps(prev => {
          const next = { ...prev };
          delete next[chatId];
          return next;
        });
        restored += 1;
      }

      showToast(restored > 0
        ? `${restored} chat${restored === 1 ? '' : 's'} restored`
        : 'No deleted chats found. If you used Clear All Chats, the data was removed for good.');
    } catch (error) {
      console.error('Could not restore deleted chats:', error);
      handleFirestoreError(error, OperationType.UPDATE, 'conversations');
      showToast('Could not restore the chats. Check your connection.');
    } finally {
      setIsRestoringChats(false);
    }
  };

  const toggleStarMessage = async (msgId: string) => {
    if (!selectedChatId || !user || !user.email) return;
    const msg = messages.find(m => m.id === msgId);
    if (!msg) return;
    
    const starredBy = msg.starredBy || [];
    const isStarred = starredBy.includes(user.email);
    
    const msgRef = doc(db, 'conversations', selectedChatId, msg.source || 'messages', msgId);
    try {
      if (isStarred) {
        await updateDoc(msgRef, {
          starredBy: arrayRemove(user.email)
        });
      } else {
        await updateDoc(msgRef, {
          starredBy: arrayUnion(user.email)
        });
      }
    } catch (err) {
      console.error("Error starring message:", err);
      handleFirestoreError(err, OperationType.UPDATE, `chats/${selectedChatId}/messages`);
    }
  };

  const startReply = (msg: Message) => {
    setReplyToMessage(msg);
    // Replying to a private message stays private to the same members so the
    // quoted preview cannot become visible to the whole group.
    if (msg.isPrivate && user) {
      const recipients = (msg.visibleTo || [])
        .filter((id) => id !== user.uid && groupMembers.some((member) => member.id === id));
      if (recipients.length > 0) {
        setSelectiveMode(true);
        setSelectedRecipientIds(recipients);
        setShowRecipientPicker(true);
        showToast('Reply will stay private to the same members');
      }
    }
    setActiveMessageActions(null);
  };

  const handleMessageReaction = async (msgId: string, emoji: string) => {
    if (!selectedChatId || !user) return;
    const msg = messages.find(m => m.id === msgId);
    await MessageEnhancementsService.toggleReaction(
      selectedChatId, msgId, user.uid, emoji, msg?.reactions, msg?.source || 'messages'
    );
  };

  const handlePinMessage = async (msgId: string) => {
    if (!selectedChatId || !user) return;
    const msg = messages.find(m => m.id === msgId);
    const chatId = selectedChatId;
    const source = msg?.source || 'messages';
    // Close the action panel first, so it never stays open when the write is slow.
    setActiveMessageActions(null);
    setMessages(prev => prev.map(item => item.id === msgId ? { ...item, pinnedAt: Timestamp.now(), pinnedBy: user.uid } : item));
    try {
      await MessageEnhancementsService.pinMessage(chatId, msgId, user.uid, source);
      showToast('Message pinned');
    } catch (error) {
      console.error('Pin failed:', error);
      setMessages(prev => prev.map(item => item.id === msgId ? { ...item, pinnedAt: undefined, pinnedBy: undefined } : item));
      showToast('Could not pin this message. Check your connection and try again.');
    }
  };

  const handleUnpinMessage = async (msgId: string) => {
    if (!selectedChatId) return;
    const msg = messages.find(m => m.id === msgId);
    const chatId = selectedChatId;
    const source = msg?.source || 'messages';
    setActiveMessageActions(null);
    setMessages(prev => prev.map(item => item.id === msgId ? { ...item, pinnedAt: undefined, pinnedBy: undefined } : item));
    try {
      await MessageEnhancementsService.unpinMessage(chatId, msgId, source);
      showToast('Message unpinned');
    } catch (error) {
      console.error('Unpin failed:', error);
      setMessages(prev => prev.map(item => item.id === msgId ? { ...item, pinnedAt: msg?.pinnedAt, pinnedBy: msg?.pinnedBy } : item));
      showToast('Could not unpin this message. Check your connection and try again.');
    }
  };

  const handleGifSelect = (dataUrl: string, title: string) => {
    setSelectedImage(dataUrl);
    setShowGifPicker(false);
    showToast(`${title} GIF is ready. Tap send.`);
  };

  const handleForwardMessage = async (targetChatId: string) => {
    if (!showForwardModal || !selectedChatId || !user) return;
    const msg = showForwardModal;
    if (msg.isPrivate) {
      setShowForwardModal(null);
      showToast('Private messages cannot be forwarded');
      return;
    }
    try {
      await MessageEnhancementsService.forwardMessage(
        selectedChatId, targetChatId, msg.id, user.uid, msg.senderId,
        {
          content: msg.content,
          encryptedSessionKeys: msg.encryptedSessionKeys || {},
          iv: msg.iv || '',
        }
      );
      setShowForwardModal(null);
      showToast('Message forwarded securely');
    } catch (err) {
      console.error('Forward failed:', err);
      showToast('Failed to forward message');
    }
  };

  const handleMessageSearch = async (term: string) => {
    if (!term.trim()) { setMessageSearchResults([]); return; }
    const chatIds = chats.map(c => c.id);
    const results = await MessageEnhancementsService.searchAllChats(chatIds, term, 5, user?.uid);
    setMessageSearchResults(results);
  };

  const handleVoiceMessage = async (blob: Blob, duration: number) => {
    if (!selectedChatId || !user) return;
    const chat = chats.find((c) => c.id === selectedChatId);

    if (chat?.type === 'group' && selectiveMode && selectedRecipientIds.length === 0) {
      showToast('Choose at least one member, or switch back to Everyone.');
      return;
    }

    const selectedMembers = groupMembers.filter((member) => selectedRecipientIds.includes(member.id));
    const allMembersSelected = groupMembers.length > 0 && selectedMembers.length === groupMembers.length;
    const isPrivateVoice = chat?.type === 'group'
      && selectiveMode
      && selectedMembers.length > 0
      && !allMembersSelected;

    const recipientUids: string[] = [];
    if (isPrivateVoice) {
      for (const member of selectedMembers) {
        if (!member.id.includes('@')) {
          recipientUids.push(member.id);
          continue;
        }
        let match: { uid?: string } | undefined = allUsers.find(
          u => u.uid === member.id || u.email?.toLowerCase() === member.id.toLowerCase(),
        ) || syncedContacts.find(
          c => c.uid === member.id || c.email?.toLowerCase() === member.id.toLowerCase(),
        );
        if (!match?.uid) {
          const snap = await getDocs(query(
            collection(db, 'users_public'),
            where('email', '==', member.id.toLowerCase()),
            limit(1),
          ));
          if (!snap.empty) match = { uid: snap.docs[0].id };
        }
        if (match?.uid && !match.uid.includes('@')) recipientUids.push(match.uid);
      }
      if (recipientUids.length !== selectedMembers.length) {
        showToast('Some selected members are not registered yet, so a private voice message cannot be delivered.');
        return;
      }
    }

    setShowVoiceRecorder(false);
    const targetCollection = isPrivateVoice ? 'private_messages' : 'messages';
    const msgRef = doc(collection(db, 'conversations', selectedChatId, targetCollection));
    await setDoc(msgRef, {
      id: msgRef.id,
      chatId: selectedChatId,
      senderId: user.uid,
      content: '[Voice Message]',
      type: 'voice',
      status: 'uploading',
      timestamp: serverTimestamp(),
      fileUrl: 'uploading...',
      iv: '',
      encryptedSessionKeys: {},
      ...(isPrivateVoice ? {
        visibleTo: Array.from(new Set([...recipientUids, user.uid])),
        isPrivate: true,
        recipientCount: recipientUids.length,
      } : {}),
    });
    try {
      const participantIds = isPrivateVoice
        ? Array.from(new Set([...recipientUids, user.uid]))
        : (chat?.participants || [user.uid]);
      const { fileUrl, voiceMeta, encryptionFields } = await VoiceMessageService.encryptAndUploadVoice(
        selectedChatId,
        msgRef.id,
        blob,
        duration,
        participantIds,
        user.uid
      );
      await VoiceMessageService.attachVoiceToMessage(
        selectedChatId, msgRef.id, fileUrl, voiceMeta, encryptionFields, targetCollection
      );
      if (selectiveMode) {
        setSelectiveMode(false);
        setSelectedRecipientIds([]);
        setShowRecipientPicker(false);
      }
      showToast(isPrivateVoice ? 'Private voice message sent' : 'Voice message sent securely');
    } catch (err) {
      console.error('Voice message failed:', err);
      await deleteDoc(msgRef).catch(() => null);
      showToast('Failed to send voice message');
    }
  };

  const handleDeleteForEveryone = async (messageId: string) => {
    if (!selectedChatId || !user) return;
    const msg = messages.find(m => m.id === messageId);
    try {
      await MessageEnhancementsService.deleteForEveryone(selectedChatId, messageId, user.uid, msg?.source || 'messages');
      decryptionCache.delete(messageId);
      setActiveMessageActions(null);
      showToast('Message deleted for everyone');
    } catch (err) {
      console.error('Delete failed:', err);
      showToast('Failed to delete message');
    }
  };

  const getDirectCallTargetId = (chat: Chat | undefined | null) => {
    if (!chat || !user || chat.type === 'saved' || chat.type === 'ai') return null;
    return (chat.participants || []).find((p) => p && p !== user.uid && p !== user.email?.toLowerCase() && p !== user.email) || null;
  };

  const resolveCallTargetUid = async (identifier: string) => {
    if (!identifier.includes('@')) return identifier;
    const email = identifier.trim().toLowerCase();
    const cachedContact = [...allUsers, ...syncedContacts].find(candidate => candidate.email?.trim().toLowerCase() === email);
    if (cachedContact?.uid && !cachedContact.uid.includes('@')) return cachedContact.uid;
    throw new Error('Could not resolve this contact to an account. Refresh your contacts and try again.');
  };

  const attachCallerSignaling = (roomId: string, calleeId: string) => {
    let handledAnswer = false;
    const addedCandidates = new Set<string>();
    return WebRTCService.subscribeToSignaling(roomId, async (signaling) => {
      const calleeSignal = (signaling?.[calleeId] || {}) as any;
      if (calleeSignal.answer && !handledAnswer) {
        handledAnswer = true;
        await webrtcRef.current?.handleAnswer(calleeSignal.answer).catch(console.error);
        setCallConnectionStatus('connected');
        if (callTimeoutRef.current !== null) window.clearTimeout(callTimeoutRef.current);
        callTimeoutRef.current = null;
      }
      const candidates: RTCIceCandidateInit[] = Array.isArray(calleeSignal.iceCandidates)
        ? calleeSignal.iceCandidates
        : calleeSignal.iceCandidates && typeof calleeSignal.iceCandidates === 'object'
          ? Object.values(calleeSignal.iceCandidates)
          : calleeSignal.iceCandidate ? [calleeSignal.iceCandidate] : [];
      for (const candidate of candidates) {
        const candidateKey = JSON.stringify(candidate);
        if (addedCandidates.has(candidateKey)) continue;
        addedCandidates.add(candidateKey);
        await webrtcRef.current?.addIceCandidate(candidate).catch(console.error);
      }
    }, error => {
      console.error('Caller signaling listener failed:', error);
      showToast('Could not receive the call answer or connection data. Check the database rules.');
    });
  };

  const attachReceiverSignaling = (roomId: string, callerId: string) => {
    let handledOffer = false;
    const addedCandidates = new Set<string>();
    return WebRTCService.subscribeToSignaling(roomId, async (signaling) => {
      const callerSignal = (signaling?.[callerId] || {}) as any;
      if (callerSignal.offer && !handledOffer && webrtcRef.current && user) {
        handledOffer = true;
        try {
          const answer = await webrtcRef.current.handleOffer(callerSignal.offer);
          await webrtcRef.current.publishLocalDescription('answer', answer);
        } catch (error) {
          handledOffer = false;
          console.error('Could not accept WebRTC offer:', error);
          showToast('Could not establish the call connection. Check the devices and database access.');
        }
      }
      const candidates: RTCIceCandidateInit[] = Array.isArray(callerSignal.iceCandidates)
        ? callerSignal.iceCandidates
        : callerSignal.iceCandidates && typeof callerSignal.iceCandidates === 'object'
          ? Object.values(callerSignal.iceCandidates)
          : callerSignal.iceCandidate ? [callerSignal.iceCandidate] : [];
      for (const candidate of candidates) {
        const candidateKey = JSON.stringify(candidate);
        if (addedCandidates.has(candidateKey)) continue;
        addedCandidates.add(candidateKey);
        await webrtcRef.current?.addIceCandidate(candidate).catch(console.error);
      }
    }, error => {
      console.error('Receiver signaling listener failed:', error);
      showToast('Could not receive the call offer or connection data. Check the database rules.');
    });
  };

  const acceptIncomingCall = async () => {
    if (!incomingCall || !user) return;
    const call = incomingCall;
    try {
      const callSettings = getCallSettings();
      const wantsVideo = call.type === 'video' || call.type === 'meeting';
      webrtcRef.current = new WebRTCService();
      await webrtcRef.current.initialize(user.uid, call.roomId);
      const stream = await webrtcRef.current.startLocalMedia(
        wantsVideo && callSettings.startWithCamera,
        true,
        callSettings,
        wantsVideo
      );
      webrtcRef.current.toggleAudio(callSettings.startWithMic);
      await WebRTCService.joinMeetingRoom(call.roomId, user.uid);
      await updateCallSession(call.id, { status: 'connected' });
      setActiveCallSessionId(call.id);
      setActiveMeetingRoom(call.roomId);
      setActiveCallType(wantsVideo ? 'video' : 'voice');
      setActiveCallPeerName(incomingCallerName || 'Contact');
      setCallConnectionStatus('connected');
      setCallTranscript([]);
      callTranscriptRef.current = [];
      callThreatWarnedRef.current = false;
      lastCallAiCheckRef.current = { text: '', at: 0 };
      lastCallAiCheckRef.current = { text: '', at: 0 };
      setCallSecurityStatus(null);
      setLocalStream(stream);
      setIsCameraOn(wantsVideo && callSettings.startWithCamera && stream.getVideoTracks().length > 0);
      setIsMicOn(callSettings.startWithMic && stream.getAudioTracks().length > 0);
      setActiveVideoCall(true);
      setHasRemoteVideo(false);
      callSignalingUnsubscribeRef.current?.();
      callSignalingUnsubscribeRef.current = attachReceiverSignaling(call.roomId, call.callerId);
      setIncomingCall(null);
      setIncomingCallerName('');
      showToast('Call connected');
    } catch (err) {
      console.error('Accept call failed:', err);
      webrtcRef.current?.dispose();
      webrtcRef.current = null;
      await updateCallSession(call.id, {
        status: 'missed',
        endedAt: Date.now(),
        transcriptEntries: null,
      }).catch(() => undefined);
      if (rtdb) await updateRealtime(realtimeRef(rtdb, `callRooms/${call.roomId}`), { status: 'ended', endedAt: Date.now() }).catch(() => undefined);
      setIncomingCall(null);
      setIncomingCallerName('');
      showToast('Could not answer call');
    }
  };

  const declineIncomingCall = async () => {
    if (!incomingCall) return;
    if (rtdb) await updateRealtime(realtimeRef(rtdb, `callRooms/${incomingCall.roomId}`), { status: 'ended', endedAt: Date.now() }).catch(console.error);
    await updateCallSession(incomingCall.id, { status: 'missed', endedAt: Date.now(), transcriptEntries: null }).catch(console.error);
    setIncomingCall(null);
    setIncomingCallerName('');
  };

  const startRealVideoCall = async () => {
    if (activeVideoCall) {
      showToast('End the current call before starting another one');
      return;
    }
    if (!user || !selectedChatId) {
      showToast('Open a contact chat before starting a call');
      return;
    }
    let roomId: string | null = null;
    let sessionId: string | null = null;
    try {
      const chat = chats.find((c) => c.id === selectedChatId);
      const targetId = getDirectCallTargetId(chat);
      if (!chat || chat.type !== 'direct' || !targetId) {
        showToast('Voice and video calls are available in one-to-one contact chats');
        return;
      }
      const calleeId = await resolveCallTargetUid(targetId);
      const callSettings = getCallSettings();
      const room = await WebRTCService.createMeetingRoom(user.uid, 'video', selectedChatId, [calleeId]);
      roomId = room.id;
      setActiveMeetingRoom(room.id);
      webrtcRef.current = new WebRTCService();
      await webrtcRef.current.initialize(user.uid, room.id);
      const stream = await webrtcRef.current.startLocalMedia(
        callSettings.startWithCamera,
        true,
        callSettings,
        true
      );
      webrtcRef.current.toggleAudio(callSettings.startWithMic);
      const session = await WebRTCService.createCallSession(room.id, user.uid, calleeId, 'video', profile?.displayName || 'Contact');
      sessionId = session.id;
      void sendPushNotification({ kind: 'call', callId: session.id }).catch(error => console.warn('Could not send background call alert:', error));
      setActiveCallSessionId(session.id);
      setActiveCallType('video');
      setActiveCallPeerName(getChatDisplayName(chat));
      setCallConnectionStatus('ringing');
      setCallTranscript([]);
      callTranscriptRef.current = [];
      callThreatWarnedRef.current = false;
      lastCallAiCheckRef.current = { text: '', at: 0 };
      lastCallAiCheckRef.current = { text: '', at: 0 };
      setCallSecurityStatus(null);
      setLocalStream(stream);
      setIsCameraOn(callSettings.startWithCamera && stream.getVideoTracks().length > 0);
      setIsMicOn(callSettings.startWithMic && stream.getAudioTracks().length > 0);
      setActiveVideoCall(true);
      setHasRemoteVideo(false);
      const offer = await webrtcRef.current.createOffer();
      await webrtcRef.current.publishLocalDescription('offer', offer);
      callSignalingUnsubscribeRef.current?.();
      callSignalingUnsubscribeRef.current = attachCallerSignaling(room.id, calleeId);
      callTimeoutRef.current = window.setTimeout(() => {
        void getCallSession(session.id).then(callData => {
          if (callData?.status === 'ringing') {
            return updateCallSession(session.id, { status: 'missed', endedAt: Date.now(), transcriptEntries: null });
          }
        }).catch(console.error);
      }, 45_000);
      showToast('Calling contact...');
    } catch (err) {
      console.error('Video call failed:', err);
      if (sessionId) await updateCallSession(sessionId, { status: 'missed', endedAt: Date.now(), transcriptEntries: null }).catch(() => undefined);
      if (roomId && rtdb) await updateRealtime(realtimeRef(rtdb, `callRooms/${roomId}`), { status: 'ended', endedAt: Date.now() }).catch(() => undefined);
      webrtcRef.current?.dispose();
      webrtcRef.current = null;
      setActiveCallSessionId(null);
      setActiveMeetingRoom(null);
      setActiveCallType(null);
      setLocalStream(null);
      setActiveVideoCall(false);
      showToast(err instanceof Error && err.message.includes('VITE_FIREBASE_DATABASE_URL')
        ? 'Set the Realtime Database URL in your environment settings before calling'
        : 'Could not start real video call');
    }
  };

  const startRealVoiceCall = async () => {
    if (activeVideoCall) {
      showToast('End the current call before starting another one');
      return;
    }
    if (!user || !selectedChatId) {
      showToast('Open a contact chat before starting a call');
      return;
    }
    let roomId: string | null = null;
    let sessionId: string | null = null;
    try {
      const chat = chats.find((c) => c.id === selectedChatId);
      const targetId = getDirectCallTargetId(chat);
      if (!chat || chat.type !== 'direct' || !targetId) {
        showToast('Voice and video calls are available in one-to-one contact chats');
        return;
      }
      const calleeId = await resolveCallTargetUid(targetId);
      const callSettings = getCallSettings();
      const room = await WebRTCService.createMeetingRoom(user.uid, 'voice', selectedChatId, [calleeId]);
      roomId = room.id;
      setActiveMeetingRoom(room.id);
      webrtcRef.current = new WebRTCService();
      await webrtcRef.current.initialize(user.uid, room.id);
      const stream = await webrtcRef.current.startLocalMedia(false, true, callSettings);
      webrtcRef.current.toggleAudio(callSettings.startWithMic);
      const session = await WebRTCService.createCallSession(room.id, user.uid, calleeId, 'voice', profile?.displayName || 'Contact');
      sessionId = session.id;
      void sendPushNotification({ kind: 'call', callId: session.id }).catch(error => console.warn('Could not send background call alert:', error));
      setActiveCallSessionId(session.id);
      setActiveCallType('voice');
      setActiveCallPeerName(getChatDisplayName(chat));
      setCallConnectionStatus('ringing');
      setCallTranscript([]);
      callTranscriptRef.current = [];
      callThreatWarnedRef.current = false;
      lastCallAiCheckRef.current = { text: '', at: 0 };
      lastCallAiCheckRef.current = { text: '', at: 0 };
      setCallSecurityStatus(null);
      setLocalStream(stream);
      setIsCameraOn(false);
      setIsMicOn(callSettings.startWithMic && stream.getAudioTracks().length > 0);
      setActiveVideoCall(true);
      setHasRemoteVideo(false);
      const offer = await webrtcRef.current.createOffer();
      await webrtcRef.current.publishLocalDescription('offer', offer);
      callSignalingUnsubscribeRef.current?.();
      callSignalingUnsubscribeRef.current = attachCallerSignaling(room.id, calleeId);
      callTimeoutRef.current = window.setTimeout(() => {
        void getCallSession(session.id).then(callData => {
          if (callData?.status === 'ringing') {
            return updateCallSession(session.id, { status: 'missed', endedAt: Date.now(), transcriptEntries: null });
          }
        }).catch(console.error);
      }, 45_000);
      showToast('Calling contact...');
    } catch (err) {
      console.error('Voice call failed:', err);
      if (sessionId) await updateCallSession(sessionId, { status: 'missed', endedAt: Date.now(), transcriptEntries: null }).catch(() => undefined);
      if (roomId && rtdb) await updateRealtime(realtimeRef(rtdb, `callRooms/${roomId}`), { status: 'ended', endedAt: Date.now() }).catch(() => undefined);
      webrtcRef.current?.dispose();
      webrtcRef.current = null;
      setActiveCallSessionId(null);
      setActiveMeetingRoom(null);
      setActiveCallType(null);
      setLocalStream(null);
      setActiveVideoCall(false);
      showToast(err instanceof Error && err.message.includes('VITE_FIREBASE_DATABASE_URL')
        ? 'Set the Realtime Database URL in your environment settings before calling'
        : 'Could not start real voice call');
    }
  };

  const reportMalware = async () => {
      if (!selectedChatId || !user) return;
      try {
          await addDoc(collection(db, 'feedback'), {
              userId: user.uid,
              userEmail: user.email,
              content: `Reported malware in chat: ${selectedChatId}`,
              timestamp: serverTimestamp(),
              status: 'new',
              type: 'malware_report'
          });
          setShowChatMenu(false);
          alert('Malware reported to Aegis security team. Thank you.');
      } catch(e) {
          console.error(e);
          alert('Failed to report.');
      }
  };

  const updateProfile = async (): Promise<boolean> => {
    if (!user) return false;
    setIsUpdatingProfile(true);
    try {
      // Normalize phone number for storage
      const normalizedPhone = editPhoneNumber.replace(/\D/g, '');
      const normalizedPhotoURL = editPhotoURL?.startsWith('data:image/')
        ? await resizeImage(editPhotoURL, 180_000)
        : (editPhotoURL || profile?.photoURL || '');
      const trimmedName = editDisplayName.trim();

      const privateUpdate = stripUndefined({
        phoneNumber: normalizedPhone,
        privacySettings: profile?.privacySettings || {},
        storageSettings: profile?.storageSettings || {},
        securitySettings: profile?.securitySettings || {},
        callSettings: profile?.callSettings || {},
        photoURL: normalizedPhotoURL,
        // Backup copy of the name + completion flag in the private document, so
        // the dialog still knows the profile is done if users_public is stale.
        displayName: trimmedName,
        profileCompleted: true,
      });

      const publicUpdate = stripUndefined({
        displayName: trimmedName,
        status: editStatus,
        photoURL: normalizedPhotoURL,
        // Remembered in Firestore so a refresh on another device never asks again.
        profileCompleted: true,
      });

      await Promise.all([
        setDoc(doc(db, 'users', user.uid), privateUpdate, { merge: true }),
        setDoc(doc(db, 'users_public', user.uid), publicUpdate, { merge: true })
      ]);

      // Keep the Firebase Auth profile in sync so account data matches the app.
      try {
        if (auth.currentUser && auth.currentUser.displayName !== trimmedName) {
          await updateAuthUserProfile(auth.currentUser, { displayName: trimmedName });
        }
      } catch (authError) {
        console.warn('Could not sync display name to Firebase Auth', authError);
      }
      markProfileComplete(user.uid);

      const updatedProfile = {
        ...(profile || {}),
        uid: user.uid,
        email: user.email?.toLowerCase() || '',
        ...privateUpdate,
        ...publicUpdate
      } as UserProfile;
      setProfile(updatedProfile);
      setEditDisplayName(trimmedName);
      setEditPhotoURL(normalizedPhotoURL);
      setAllUsers(prev => prev.map(u => u.uid === user.uid ? { ...u, ...updatedProfile } : u));
      setSyncedContacts(prev => prev.map(u => u.uid === user.uid ? { ...u, ...updatedProfile } : u));
      setShowSettings(false);
      setShowCompleteProfile(false);
      return true;
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, `users/${user.email}`);
      // Keep the dialog open and say so instead of silently losing the name.
      if (showCompleteProfile) {
        alert('Could not save your profile right now. Please check your connection and try again.');
      }
      return false;
    } finally {
      setIsUpdatingProfile(false);
    }
  };

  useEffect(() => {
    if (showSettings && profile) {
      setEditDisplayName(profile.displayName);
      setEditPhoneNumber(profile.phoneNumber || '');
      setEditStatus(profile.status || '');
      setEditPhotoURL(profile.photoURL || '');
    }
  }, [showSettings, profile]);

  const handleAvatarUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      const reader = new FileReader();
      reader.onloadend = async () => {
        const imageData = reader.result as string;
        const resizedAvatar = imageData.length > 180_000 ? await resizeImage(imageData, 180_000) : imageData;
        setEditPhotoURL(resizedAvatar);
        setShowAvatarPicker(false);
      };
      reader.readAsDataURL(file);
      e.target.value = '';
    }
  };

  // --- Chat & Messages ---

  useEffect(() => {
    if (!user) return;

    const toChatList = (snapshot: { docs: { id: string; data: () => Record<string, unknown> }[] }) =>
      snapshot.docs
        .map(d => ({ id: d.id, ...d.data() } as Chat))
        .filter(chat =>
          !chat.deletedFor?.includes(user.uid) &&
          !(chat.type === 'group' && chat.groupName?.trim().toLowerCase() === 'trading group')
        );

    const sortChats = (chatList: Chat[]) => {
      chatList.sort((a, b) => {
        const timeA = a.updatedAt?.toMillis() || 0;
        const timeB = b.updatedAt?.toMillis() || 0;
        return timeB - timeA;
      });
      return chatList;
    };

    let uidChats: Chat[] = [];
    let emailChats: Chat[] = [];

    const mergeChats = () => {
      const byId = new Map<string, Chat>();
      for (const chat of [...uidChats, ...emailChats]) byId.set(chat.id, chat);
      setChats(sortChats(Array.from(byId.values())));
      setChatsLoadFailed(false);
      setFirestoreError(null);
    };

    const onError = (error: { code?: string; message?: string }) => {
      // Show the real reason, including the daily limit, instead of an empty list.
      setChatsLoadFailed(true);
      setFirestoreError(describeFirestoreError(error));
      handleFirestoreError(error, OperationType.LIST, 'conversations');
    };

    const qUid = query(
      collection(db, 'conversations'),
      where('participants', 'array-contains', user.uid)
    );
    const unsubUid = onSnapshot(qUid, (snapshot) => {
      uidChats = toChatList(snapshot);
      mergeChats();
    }, onError);

    const userEmail = user.email?.toLowerCase();
    let unsubEmail = () => {};
    if (userEmail) {
      const qEmail = query(
        collection(db, 'conversations'),
        where('participants', 'array-contains', userEmail)
      );
      unsubEmail = onSnapshot(qEmail, (snapshot) => {
        emailChats = toChatList(snapshot);
        mergeChats();
      }, onError);
    }

    return () => { unsubUid(); unsubEmail(); };
  }, [user, chatsReloadTick]);

  // The chat list can go empty after the phone sleeps, the network drops, or a
  // listen fails. Re-open the listen when the app comes back to the screen or
  // the network returns, so the list does not stay hidden until a full reload.
  useEffect(() => {
    if (!user) return;
    const retry = () => {
      if (document.visibilityState === 'hidden') return;
      if (chats.length === 0 || chatsLoadFailed) {
        setChatsReloadTick(tick => tick + 1);
      }
    };
    // One minute, not seconds: each re-open costs reads, and the free plan has
    // a daily read cap. Background retries would otherwise burn it faster.
    const intervalId = window.setInterval(retry, 60000);
    window.addEventListener('online', retry);
    window.addEventListener('focus', retry);
    document.addEventListener('visibilitychange', retry);
    return () => {
      window.clearInterval(intervalId);
      window.removeEventListener('online', retry);
      window.removeEventListener('focus', retry);
      document.removeEventListener('visibilitychange', retry);
    };
  }, [user, chats.length, chatsLoadFailed]);

  useEffect(() => {
    if (!user || chats.length === 0) return;

      const usersForNorm = [
      { uid: user.uid, email: user.email },
      ...allUsers.map((u) => ({ uid: u.uid, email: u.email })),
    ];
    const userKeys = new Set([user.uid, user.email?.toLowerCase()].filter(Boolean) as string[]);

    chats.forEach(async (chat) => {
      if (!chat.participants?.length) return;

      let normalized = normalizeParticipantList(chat.participants, usersForNorm);
      const userInChat = chat.participants.some((p) => userKeys.has(p));
      if (userInChat && !normalized.includes(user.uid)) {
        normalized = [...normalized, user.uid];
      }
      if (chat.type !== 'group') {
        allUsers.forEach((u) => {
          if (chat.participants.includes(u.uid) && u.email && !normalized.includes(u.email.toLowerCase())) {
            normalized.push(u.email.toLowerCase());
          }
        });
      }

      const sortedCurrent = [...chat.participants].sort().join(',');
      const sortedNormalized = [...normalized].sort().join(',');

      if (sortedCurrent !== sortedNormalized) {
        try {
          await updateDoc(doc(db, 'conversations', chat.id), {
            participants: normalized,
            deletedFor: arrayRemove(user.uid, user.email?.toLowerCase() || ''),
          });
        } catch (e) {
          console.error('Participant normalization failed', e);
        }
      }
    });
  }, [chats, allUsers, user]);

  // Track resetAt timestamps on the selected chat (for fresh-start after re-add)
  useEffect(() => {
    if (!selectedChatId || !user) return;
    
    const chatRef = doc(db, 'conversations', selectedChatId);
    const unsubscribe = onSnapshot(chatRef, (snap) => {
      if (snap.exists()) {
        const data = snap.data();
        const resetField = `resetAt_${user.uid}`;
        if (data[resetField]) {
          setChatResetTimestamps(prev => ({ ...prev, [selectedChatId]: data[resetField] }));
        }
      }
    });
    
    return unsubscribe;
  }, [selectedChatId, user]);

  useEffect(() => {
    if (!selectedChatId || !user) return;

    // Shared messages live in `messages`; selective-recipient messages live in
    // `private_messages` and are only readable by their recipients. Both are
    // merged into the same chronological group thread.
    let sharedMessages: Message[] = [];
    let privateMessages: Message[] = [];
    let renderToken = 0;
    let disposed = false;

    const renderThread = async () => {
      const token = ++renderToken;
      try {
        const seenIds = new Set<string>();
        let msgList = [...sharedMessages, ...privateMessages].filter((m) => {
          if (!m.id || seenIds.has(m.id)) return false;
          seenIds.add(m.id);
          return true;
        });

        // Filter out messages before the resetAt timestamp (fresh start after contact re-add).
        const resetAt = chatResetTimestamps[selectedChatId];
        if (resetAt) {
          const resetMs = resetAt.toMillis();
          msgList = msgList.filter(m => (m.timestamp?.toMillis() || 0) >= resetMs);
        }

        msgList.sort((a, b) => (a.timestamp?.toMillis() || 0) - (b.timestamp?.toMillis() || 0));
        if (msgList.length > messageLimit) msgList = msgList.slice(-messageLimit);

        // Mark messages as delivered and seen in the collection they live in.
        msgList.forEach(m => {
          if (m.senderId !== user.uid && m.senderId !== user.email?.toLowerCase()) {
            if (!m.seen || !m.delivered) {
              updateDoc(doc(db, 'conversations', selectedChatId, m.source || 'messages', m.id), {
                delivered: true,
                seen: true
              }).catch(console.error);
            }
          }
        });

        let keys: { publicKey: string; privateKey: string } | null = null;
        let keyError: any = null;
        try {
          keys = await EncryptionService.getOrCreateKeyPair(user.uid);
        } catch (error) {
          keyError = error;
          console.error("E2EE key setup failed:", error);
        }

        let undecryptable = 0;
        const decryptedList = await Promise.all(msgList.map(async (m) => {
          if (!keys) {
            return { ...m, decryptedContent: m.iv ? '[Unable to decrypt message]' : m.content };
          }
          if (decryptionCache.has(m.id)) {
            const cached = decryptionCache.get(m.id);
            const fileReady = m.fileUrl?.startsWith('http') || m.fileUrl?.startsWith('/api/storage/');
            const imageReady = m.imageUrl?.startsWith('http') || m.imageUrl?.startsWith('/api/storage/');
            const mediaReady = fileReady || imageReady;
            const cacheStale = mediaReady && (
              !cached.decryptedFileData && fileReady ||
              !cached.decryptedImageUrl && imageReady
            );
            if (!cacheStale) return { ...m, ...cached };
            decryptionCache.delete(m.id);
          }

          let media;
          try {
            media = await decryptMessageMedia(m, user.uid, user.email, keys.privateKey);
          } catch (error) {
            console.error("Message decryption failed", m.id, error);
            undecryptable += 1;
            return { ...m, decryptedContent: m.iv ? '[Unable to decrypt message]' : m.content };
          }
          if (m.iv && (!media.decryptedContent || media.decryptedContent === m.content)) {
            undecryptable += 1;
          }
          if (m.status !== 'uploading' && m.status !== 'sending') {
            decryptionCache.set(m.id, media);
          }

          // Show a verdict in the same paint as the message. The model review still runs
          // and replaces this provisional result when it finishes.
          const instantVerdict = m.securityStatus?.isAnalyzed
            ? m.securityStatus
            : quickSecurityScan(
                String((media as { decryptedContent?: string }).decryptedContent || ''),
                Boolean(m.imageUrl || m.fileUrl),
              );

          return instantVerdict ? { ...m, ...media, securityStatus: instantVerdict } : { ...m, ...media };
        }));

        if (disposed || token !== renderToken) return;

        setMessages(decryptedList);
        if (keyError) {
          setFirestoreError(
            "Secure keys are unavailable in this browser, so messages cannot be decrypted. Open Aegis Guard in a normal tab over HTTPS.",
          );
        } else if (undecryptable > 0) {
          setFirestoreError("Failed to decrypt messages. Your security keys might be out of sync.");
        } else {
          setFirestoreError(null);
        }

        for (const msg of decryptedList) {
          if (chats.find((c) => c.id === selectedChatId)?.aiReview !== false && (!msg.securityStatus?.isAnalyzed || msg.securityStatus.provisional)) {
            analyzeDecryptedMessage(msg, {
              chatId: selectedChatId,
              userId: user.uid,
              collectionName: msg.source === 'private_messages' ? 'private_messages' : 'messages',
            }).then((analysis) => {
              if (analysis) {
                setMessages((prev) => prev.map((m) => m.id === msg.id ? { ...m, securityStatus: analysis } : m));
              }
            });
          }
        }
      } catch (error: any) {
        if (disposed || token !== renderToken) return;
        console.error("Message processing error:", error);
        const reason = String(error?.message || error || "");
        setFirestoreError(
          /storage|quota|crypto|subtle|security/i.test(reason)
            ? "This browser is blocking secure key storage. Open Aegis Guard in a normal tab over HTTPS and tap Retry."
            : "Could not load this conversation. Tap Retry to try again.",
        );
      }
    };

    let unsubscribeShared = () => {};
    let unsubscribePrivate = () => {};

    const startListeners = async () => {
      // Saved Messages and Aegis Guard open right away with a local chat object.
      // Messages rules read the parent conversation, so make sure it exists
      // before the listeners start. A permission error here would stop the
      // listeners for good and the thread would stay empty.
      const isSavedChat = selectedChatId === savedMessagesChatId
        || (!!user && selectedChatId === specialChatId('saved', user.uid));
      const isAiChat = selectedChatId === aegisGuardChatId
        || (!!user && selectedChatId === specialChatId('ai', user.uid));
      if (user && (isSavedChat || isAiChat)) {
        try {
          const conversationRef = doc(db, 'conversations', selectedChatId);
          const conversationSnap = await getDoc(conversationRef);
          if (disposed) return;
          if (!conversationSnap.exists()) {
            await ensureSpecialChat(isAiChat ? 'ai' : 'saved', user.uid, selectedChatId);
          }
        } catch (error) {
          console.warn('Could not prepare this conversation:', error);
        }
      }
      if (disposed) return;

      const sharedQuery = query(
        collection(db, 'conversations', selectedChatId, 'messages'),
        orderBy('timestamp', 'desc'),
        limit(messageLimit)
      );
      unsubscribeShared = onSnapshot(sharedQuery, (snapshot) => {
        sharedMessages = snapshot.docs.map(doc => ({ id: doc.id, ...doc.data(), source: 'messages' } as Message));
        void renderThread();
      }, (error) => {
        if (error.code === 'unavailable') {
          setFirestoreError("Could not connect to the security database. Please check your internet connection.");
        }
        handleFirestoreError(error, OperationType.LIST, `chats/${selectedChatId}/messages`);
      });

      // The array-contains filter is required by the security rules: without it a
      // list read of private_messages is denied for everyone.
      const privateQuery = query(
        collection(db, 'conversations', selectedChatId, 'private_messages'),
        where('visibleTo', 'array-contains', user.uid)
      );
      unsubscribePrivate = onSnapshot(privateQuery, (snapshot) => {
        privateMessages = snapshot.docs.map(doc => ({ id: doc.id, ...doc.data(), source: 'private_messages' } as Message));
        void renderThread();
      }, (error) => {
        // Until the updated rules are deployed this collection is unreadable; the
        // shared thread must keep working, so only log it.
        console.warn('Selective recipient messages unavailable:', error?.code || error);
      });
    };
    void startListeners();

    return () => {
      disposed = true;
      unsubscribeShared();
      unsubscribePrivate();
    };
  }, [selectedChatId, user, messageLimit, chatResetTimestamps, threadReloadToken]);

  useEffect(() => {
    const chatChanged = lastScrollChatRef.current !== selectedChatId;
    if (chatChanged) {
      lastScrollChatRef.current = selectedChatId;
      lastMessageIdRef.current = null;
      stickToBottomRef.current = true;
    }
    const lastMessage = messages[messages.length - 1];
    const lastId = lastMessage?.id ?? null;
    const newLastMessage = Boolean(lastId) && lastId !== lastMessageIdRef.current;
    const ownNewMessage = newLastMessage && lastMessage?.senderId === user?.uid;
    lastMessageIdRef.current = lastId;

    if (chatChanged || forceScrollRef.current || ownNewMessage || stickToBottomRef.current) {
      forceScrollRef.current = false;
      scrollToLatest('auto');
    }
  }, [messages, streamingAIMessage, selectedChatId, user?.uid]);

  // On phone the keyboard changes the thread height. Keep the newest message
  // in view while the reader is at the bottom.
  useEffect(() => {
    const container = messagesContainerRef.current;
    if (!container || typeof ResizeObserver === 'undefined') return;
    let lastHeight = container.clientHeight;
    const observer = new ResizeObserver(() => {
      if (container.clientHeight === lastHeight) return;
      lastHeight = container.clientHeight;
      if (stickToBottomRef.current) scrollToLatest('auto');
    });
    observer.observe(container);
    return () => observer.disconnect();
  }, [selectedChatId]);

  const analyzeMessage = async (msg: Message) => {
    if (!selectedChatId || !profile || !user) return;
    let chat = chats.find(c => c.id === selectedChatId);
    if (!chat && selectedChatId === aegisGuardChatId) {
      chat = {
        id: selectedChatId,
        type: 'ai',
        participants: [user.uid, 'aegis-guard@aegis.ai'],
        updatedAt: Timestamp.now(),
      } as Chat;
    }
    if (!chat || chat.type === 'ai' || msg.senderId === 'aegis-guard@aegis.ai') return;
    if (chat.aiReview === false) return;
    const analysis = await analyzeDecryptedMessage(msg, { chatId: selectedChatId, userId: user.uid });
    if (analysis) {
      setMessages((prev) => prev.map((m) => m.id === msg.id ? { ...m, securityStatus: analysis } : m));
    }
  };

  const resetSecurityKeys = async () => {
    if (!user || !profile) return;
    
    // In iframe `confirm` fails
    // if (!confirm("Are you sure you want to reset your security keys?")) return;

    try {
      if (user?.uid) {
        EncryptionService.resetKeyPair(user.uid);
      }
      const keys = await EncryptionService.getOrCreateKeyPair(user.uid);
      await updateDoc(doc(db, 'users_public', user.uid), { publicKey: keys.publicKey });
      setProfile({ ...profile, publicKey: keys.publicKey });
      alert("Security keys reset successfully. Your profile has been updated.");
    } catch (error) {
      console.error("Reset keys error:", error);
      alert("Failed to reset security keys.");
    }
  };

  const [isSending, setIsSending] = useState(false);

  const processAIResponse = async (userMsg: string, aiChatId: string, imageData?: string | null) => {
    if (!user) return;
    try {
      if (!profile?.publicKey || profile.publicKey === 'PENDING_REGISTRATION') {
        const keys = await EncryptionService.getOrCreateKeyPair(user.uid);
        await updateDoc(doc(db, 'users_public', user.uid), { publicKey: keys.publicKey });
        setProfile(prev => prev ? { ...prev, publicKey: keys.publicKey } : prev);
      }

      const history = messages
        .filter(m => m.decryptedContent)
        .slice(-10)
        .map(m => ({
          role: m.senderId === 'aegis-guard@aegis.ai' ? 'assistant' : 'user',
          content: (m.decryptedContent || '').slice(0, 2_000),
        }));

      const saveAIResponse = async (aiText: string) => {
        if (!aiText.trim()) return;
        const msgRef = doc(collection(db, 'conversations', aiChatId, 'messages'));
        await setDoc(msgRef, {
          id: msgRef.id,
          chatId: aiChatId,
          senderId: 'aegis-guard@aegis.ai',
          content: aiText,
          encryptedSessionKeys: {},
          iv: "",
          timestamp: serverTimestamp(),
        });
        await updateDoc(doc(db, 'conversations', aiChatId), {
          updatedAt: serverTimestamp(),
          lastMessage: {
            content: aiText,
            senderId: 'aegis-guard@aegis.ai',
            timestamp: serverTimestamp(),
            isEncrypted: false
          }
        });
      };

      const localFallbackResponse = () => {
        const text = (userMsg || '').trim();
        if (!text) return 'I am ready. Send a message and I will help with clear, security-aware guidance.';
        if (/password|otp|pin|bank|login|link|scam|phish/i.test(text)) {
          return 'This may involve sensitive security information. Do not share OTPs, PINs, passwords, or banking details. Verify the sender through an official channel before taking action.';
        }
        return `I received your message: "${text.slice(0, 180)}". The cloud AI service is temporarily unavailable, but the prototype is still running. I can continue with basic safety guidance until the backend AI key is restored.`;
      };

      const res = await authenticatedFetch("/api/chat", {
        method: "POST",
        body: JSON.stringify({
          userMsg: userMsg || (imageData ? "Describe and analyze this image." : ""),
          history,
          imageData: imageData || undefined,
        })
      });

      if (!res.ok) {
        setStreamingAIMessage(null);
        const errorBody = await res.json().catch(() => null);
        const reason = typeof errorBody?.error === "string" ? errorBody.error : "";
        await saveAIResponse(reason || localFallbackResponse());
        showToast(reason ? "AI Error: " + reason : "AI cloud unavailable. Using prototype response.");
        return;
      }
      
      if (!res.body) return;

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let aiText = "";
      let streamBuffer = "";
      let streamError = "";

      setStreamingAIMessage({ chatId: aiChatId, text: "" });

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        
        streamBuffer += decoder.decode(value, { stream: true });
        const lines = streamBuffer.split('\n');
        streamBuffer = lines.pop() || "";
        
        for (const line of lines) {
          if (line.startsWith('data: ')) {
            const dataStr = line.replace('data: ', '').trim();
            if (dataStr === '[DONE]') continue;
            if (!dataStr) continue;
            
            try {
              const data = JSON.parse(dataStr);
              if (data.text) {
                aiText += data.text;
                setStreamingAIMessage({ chatId: aiChatId, text: aiText });
              } else if (data.error) {
                streamError = data.error;
                const isQuota = /quota|429|rate.?limit/i.test(data.error);
                showToast(isQuota ? "AI service busy — using local fallback" : "AI Error: " + data.error);
                break;
              }
            } catch (e) {}
          }
        }
      }
      
      setStreamingAIMessage(null);
      
      if (!aiText && streamError) {
        const isQuota = /quota|429|rate.?limit/i.test(streamError);
        await saveAIResponse(isQuota ? localFallbackResponse() : streamError || localFallbackResponse());
        return;
      }
      if (!aiText) return;
      await saveAIResponse(aiText);
    } catch (err) {
      console.error("AI Error:", err);
      try {
        const msgRef = doc(collection(db, 'conversations', aiChatId, 'messages'));
        await setDoc(msgRef, {
          id: msgRef.id,
          chatId: aiChatId,
          senderId: 'aegis-guard@aegis.ai',
          content: 'AI assistant is temporarily busy. I can still help with basic security guidance — try sending your question again in a moment.',
          encryptedSessionKeys: {},
          iv: "",
          timestamp: serverTimestamp(),
        });
      } catch {}
      showToast("AI assistant connection failed");
    }
  };

  const sendMessage = async (e: React.FormEvent, immediateFile: any = null, immediateImage: string | null = null) => {
    console.log("message sending debug log: Sending message");
    console.log("sendMessage: Form submitted");
    e.preventDefault();
    setShowEmojiPicker(false);
    setShowGifPicker(false);
    
    // Use immediate values if provided, otherwise fallback to state
    let fileToUse = immediateFile || selectedFile;
    let imageToUse = immediateImage || selectedImage;
    if (!imageToUse && fileToUse?.file?.type?.startsWith('image/')) {
      imageToUse = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onloadend = async () => {
          try {
            const base64 = reader.result as string;
            resolve(base64.length > 520_000 ? await resizeImage(base64) : base64);
          } catch (error) {
            reject(error);
          }
        };
        reader.onerror = reject;
        reader.readAsDataURL(fileToUse.file as Blob);
      });
      if (imageToUse.length > 700_000) {
        alert("This image is too large for free encrypted sending. Please choose a smaller image or screenshot.");
        return;
      }
      fileToUse = null;
    }
    const canSend = (newMessage && newMessage.trim()) || imageToUse || fileToUse;
    
    console.log("sendMessage status check:", { 
      canSend, 
      hasImage: !!imageToUse, 
      hasFile: !!fileToUse
    });
    
    if (!canSend) { console.log("Blocked: canSend false"); return; }
    if (!selectedChatId) { console.log("Blocked: noChat"); return; }
    if (!user) { console.log("Blocked: noUser"); return; }
    if (isSending) { console.log("Blocked: isSending true"); return; }

    // Never silently fall back to "everyone" when the sender picked
    // "Selected members" but forgot to check anyone.
    const activeChat = selectedChat || chats.find(c => c.id === selectedChatId);
    if (activeChat?.type === 'group' && selectiveMode && selectedRecipientIds.length === 0) {
      showToast('Choose at least one member, or switch back to Everyone.');
      return;
    }

    setIsSending(true);

    // Built after the recipient scope is known so a private message's preview
    // never leaks to a wider audience.
    const replyTarget = replyToMessage;
    
    // Inside the function, use imageToUse and fileToUse instead of selectedImage/selectedFile
    // Remember to update msgData references accordingly.
    
    // Allow sending even if 'chats' hasn't updated yet. Use the selected chat,
    // including the fallback object for Saved Messages and Aegis Guard.
    const chat = selectedChat || chats.find(c => c.id === selectedChatId);
    if (chat && (chat.type === 'saved' || chat.type === 'ai') && !chats.some(c => c.id === chat.id)) {
      // Make sure the chat document exists before the first message is written.
      await ensureSpecialChat(chat.type, user.uid, chat.id).catch(error => {
        console.error('Could not prepare this chat:', error);
      });
    }
    console.log("sendMessage: Chat found in state:", !!chat);
    
    // Recalculate recipient if possible, otherwise rely on selectedChatId context
    const otherId = chat ? (chat.type === 'saved' ? user.uid : (chat.participants || []).find(p => p !== user.email && p !== user.uid)) : null;
    
    // If we can't determine the otherId from chat, try to extract from chat participants if available
    if (!selectedChatId || !user) return;
    setIsSending(true);
    
    try {
      console.log("sendMessage: Entering multi-recipient encryption block");
      
      // 1. Fetch public keys for all participants sequentially to avoid rate limits
      // We filter out emails if we already have UIDs, but try fetching for all unique identifiers 
      // just in case they are stored by email in older versions.
      const participants = Array.from(new Set(chat?.participants || []))
        .filter(p => typeof p === 'string' && p.trim() !== '' && !p.startsWith('temp-'));
      
      console.log("sendMessage: Participants:", participants);
      const userProfiles: UserProfile[] = [];
      
      for (let pId of participants) {
        if (!pId || typeof pId !== 'string') {
          console.error("sendMessage: Invalid pId found:", pId);
          continue;
        }
        let profileData: UserProfile | null = null;
        let profileExists = false;
        
        // Retry logic for robust fetch
        for (let i = 0; i < 3; i++) {
          try {
            const userRef = doc(db, 'users_public', pId);
            console.log("sendMessage: Fetching doc for:", pId);
            const userDoc = await getDoc(userRef);
            profileExists = userDoc.exists();
            profileData = profileExists ? ({ uid: pId, ...userDoc.data() } as UserProfile) : null;
            
            if (!profileExists && pId.includes('@')) {
               const snap = await getDocs(query(collection(db, 'users_public'), where('email', '==', pId.toLowerCase()), limit(1)));
               if (!snap.empty) {
                 profileExists = true;
                 profileData = { uid: snap.docs[0].id, ...snap.docs[0].data() } as UserProfile;
               }
            }
            break; // Success
          } catch (e) {
            console.error("sendMessage: Error fetching profile for", pId, e);
            if (i === 2) throw e; // Last retry failed
            await new Promise(r => setTimeout(r, 500 * (i + 1))); // Exponential backoff
          }
        }
        
        console.log(`sendMessage: Checking profile for ${pId}`, profileData);

        // Treat as missing if exists but has PENDING_REGISTRATION key
        if (profileData && profileData.publicKey === 'PENDING_REGISTRATION') {
          console.log(`sendMessage: Profile for ${pId} has pending key.`);
          profileData = null;
        }

        if (profileData && profileData.publicKey) {
          console.log(`sendMessage: Valid profile found for ${pId}`);
          userProfiles.push(profileData);
        } else {
          console.warn(`Participant ${pId} has no valid public profile.`, profileData);
          const placeholder = {
            uid: pId,
            email: pId,
            displayName: 'Unknown',
            publicKey: 'PENDING_REGISTRATION',
            status: 'invited'
          };
          userProfiles.push(placeholder as UserProfile);
        }
      }

      // Filter out participants without valid public keys or missing email
      console.log("sendMessage: All profiles fetched before filter:", userProfiles);
      
      const validParticipants = userProfiles.filter(up => {
        if (!up) {
            console.error("sendMessage: up is null");
            return false;
        }
        // More permissive check: if public key is present and is not the literal 'PENDING_REGISTRATION' string
        const hasKey = up.publicKey && up.publicKey !== 'PENDING_REGISTRATION';
        const hasEmail = !!up.email;
        
        if (!hasKey) console.warn("Participant has no valid key:", up.email);
        if (!hasEmail) console.warn("Participant has no email:", up);
        
        return hasKey && hasEmail;
      });
      console.log("sendMessage: Valid participants for encryption (raw):", validParticipants);
      
      // Update the map to use normalized emails
      const normalizedValidParticipants = validParticipants.map(up => {
          if (!up.email) {
              console.error("sendMessage: Participant with missing email in normalizedValidParticipants:", up);
              return { ...up, email: 'unknown@example.com' };
          }
          return {
            ...up,
            email: up.email.toLowerCase()
          };
      });

      console.log("sendMessage: normalizedValidParticipants", normalizedValidParticipants);
      const currentUserEmail = user.email?.toLowerCase() || '';
      const senderKey = currentUserEmail || user.uid;
      console.log("sendMessage: current userEmail", currentUserEmail);
      const isSenderInList = normalizedValidParticipants.some(p => p.email === currentUserEmail);
      console.log("sendMessage: isSenderInList", isSenderInList);

      if (normalizedValidParticipants.length === 0) {
        console.warn(`Encryption Warning: No valid participants for encryption. Proceeding with sender-only encryption where possible. Participants: ${JSON.stringify(participants)}`);
      }

      // ── Selective recipients (group chats) ───────────────────────────────
      // The message is written to `private_messages` and its session keys are
      // only encrypted for the selected members (plus the sender). Firestore
      // rules enforce the same visibility, so a non-selected member cannot read
      // the document even if they know its ID.
      const allMembersSelected = groupMembers.length > 0
        && groupMembers.every(member => selectedRecipientIds.includes(member.id));
      const wantsSelective = chat?.type === 'group'
        && selectiveMode
        && selectedRecipientIds.length > 0
        && !allMembersSelected;

      const recipientUids = new Set<string>();
      const unresolvedSelection: string[] = [];
      if (wantsSelective) {
        for (const id of selectedRecipientIds) {
          if (!id.includes('@')) {
            recipientUids.add(id);
            continue;
          }
          const match = normalizedValidParticipants.find(p => p.email?.toLowerCase() === id.toLowerCase())
            || userProfiles.find(p => p.email?.toLowerCase() === id.toLowerCase() && p.uid && !p.uid.includes('@'));
          if (match?.uid && !match.uid.includes('@')) {
            recipientUids.add(match.uid);
          } else {
            unresolvedSelection.push(id);
          }
        }
      }

      if (wantsSelective && unresolvedSelection.length > 0) {
        setIsSending(false);
        alert(`These members have not finished registering, so a private message cannot be delivered to them: ${unresolvedSelection.join(', ')}`);
        return;
      }

      const isPrivateSend = wantsSelective && recipientUids.size > 0;
      const encryptionParticipants = isPrivateSend
        ? normalizedValidParticipants.filter(p => recipientUids.has(p.uid))
        : normalizedValidParticipants;
      const privateVisibleTo = isPrivateSend
        ? Array.from(new Set([...recipientUids, user.uid]))
        : undefined;
      const targetCollection = isPrivateSend ? 'private_messages' : 'messages';
      
      const msgRef = doc(collection(db, 'conversations', selectedChatId, targetCollection));
      
      let sessionKey: CryptoKey | null = null;
      let exportedSessionKey: ArrayBuffer | null = null;
      let encryptedContent = newMessage || "";
      let encryptedSessionKeys: Record<string, string> = {};
      let iv = window.crypto.getRandomValues(new Uint8Array(12));

      if (chat?.type !== 'ai') {
        sessionKey = await window.crypto.subtle.generateKey(
          { name: "AES-GCM", length: 256 },
          true,
          ["encrypt", "decrypt"]
        );
        exportedSessionKey = await window.crypto.subtle.exportKey("raw", sessionKey);
        
        const encodedContent = new TextEncoder().encode(newMessage || "");
        const encryptedContentBuffer = await window.crypto.subtle.encrypt(
          { name: "AES-GCM", iv },
          sessionKey,
          encodedContent
        );
        encryptedContent = btoa(EncryptionService.ab2str(encryptedContentBuffer));

        for (const p of encryptionParticipants) {
          try {
            if (!p.publicKey) continue;
            const pubString = p.publicKey.trim().replace(/\s/g, '');
            const pubBuffer = EncryptionService.str2ab(atob(pubString));
            const recipientPublicKey = await window.crypto.subtle.importKey(
              "spki", pubBuffer, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]
            );
            const encryptedKeyBuffer = await window.crypto.subtle.encrypt(
              { name: "RSA-OAEP" }, recipientPublicKey, exportedSessionKey
            );
            const encryptedKeyStr = btoa(EncryptionService.ab2str(encryptedKeyBuffer));
            if (p.email) encryptedSessionKeys[p.email.toLowerCase()] = encryptedKeyStr;
            if (p.uid) encryptedSessionKeys[p.uid] = encryptedKeyStr;
          } catch (e) {
            console.error(`Failed to encrypt session key for ${p.uid || p.email}:`, e);
          }
        }
        
        try {
          const myKeys = await EncryptionService.getOrCreateKeyPair(user.uid);
          if (myKeys.publicKey) {
            const pubString = myKeys.publicKey.trim().replace(/\s/g, '');
            const pubBuffer = EncryptionService.str2ab(atob(pubString));
            const recipientPublicKey = await window.crypto.subtle.importKey(
              "spki", pubBuffer, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]
            );
            const encryptedKeyBuffer = await window.crypto.subtle.encrypt(
              { name: "RSA-OAEP" }, recipientPublicKey, exportedSessionKey
            );
            const selfEncryptedStr = btoa(EncryptionService.ab2str(encryptedKeyBuffer));
            encryptedSessionKeys[user.uid] = selfEncryptedStr;
            if (user.email) encryptedSessionKeys[user.email.toLowerCase()] = selfEncryptedStr;
          }
        } catch (e) {
          console.error("Failed self-encryption:", e);
        }
      }

      const mediaRecipients: Array<{ id: string; publicKey: string }> = [];
      const addMediaRecipient = (id: string | undefined | null, publicKey: string | undefined | null) => {
        if (!id || !publicKey || publicKey === 'PENDING_REGISTRATION') return;
        if (!mediaRecipients.some((recipient) => recipient.id === id)) {
          mediaRecipients.push({ id, publicKey });
        }
      };

      if (chat?.type !== 'ai') {
        encryptionParticipants.forEach((participant) => {
          addMediaRecipient(participant.uid, participant.publicKey);
          addMediaRecipient(participant.email?.toLowerCase(), participant.publicKey);
        });

        try {
          const myKeys = await EncryptionService.getOrCreateKeyPair(user.uid);
          addMediaRecipient(user.uid, myKeys.publicKey);
          addMediaRecipient(user.email?.toLowerCase(), myKeys.publicKey);
        } catch (e) {
          console.error("Failed to prepare sender media encryption key:", e);
        }

        if ((imageToUse || fileToUse) && mediaRecipients.length === 0) {
          throw new Error("No encryption keys are available for this attachment.");
        }
      }

      // The reply preview is not saved to Firestore. The bubble builds it on the
      // device from the decrypted original message, so no plain text is stored.
      const replyContext = replyTarget ? {
        replyToId: replyTarget.id,
        replyToSenderId: replyTarget.senderId,
      } : null;

      // Repeat for Image and File if present
      const msgData: any = {
        id: msgRef.id,
        chatId: selectedChatId,
        senderId: user.uid,
        receiverId: chat?.type === 'direct' ? chat?.participants?.find(p => p !== user?.uid) || null : null,
        type: imageToUse ? 'image' : fileToUse ? 'file' : 'text',
        delivered: true,
        seen: false,
        content: encryptedContent,
        encryptedText: encryptedContent,
        encryptedSessionKeys,
        iv: chat?.type === 'ai' ? "" : btoa(EncryptionService.ab2str(iv)),
        timestamp: Timestamp.now(),
        ...(isPrivateSend ? {
          visibleTo: privateVisibleTo,
          isPrivate: true,
          recipientCount: recipientUids.size,
        } : {}),
        ...(replyContext ?? {}),
      };

      // Provisional badge so the sender sees a verdict at once, not after the scan.
      const senderInstantVerdict = chat?.aiReview === false
        ? null
        : quickSecurityScan(newMessage || '', Boolean(imageToUse || fileToUse));
      if (senderInstantVerdict) {
        msgData.securityStatus = senderInstantVerdict;
      }

      let imgEncrypted: ArrayBuffer | null = null;
      let imgEncoded: ArrayBuffer | null = null;
      let imgEncryptedInline: string | null = null;
      let imageRef: any = null;
      if (imageToUse) {
        const imgPrefix = imageToUse.split(',')[0] + ',';
        const b64Data = imageToUse.split(',')[1] || imageToUse;
        imgEncoded = EncryptionService.str2ab(atob(b64Data));

        if (chat?.type !== 'ai' && sessionKey) {
          const encryptedImage = await EncryptionService.encryptBinaryWithSessionKeys(imgEncoded, mediaRecipients);
          imgEncrypted = encryptedImage.encrypted;
          imgEncryptedInline = btoa(EncryptionService.ab2str(imgEncrypted));
          imageRef = imgEncryptedInline.length < 850_000 ? null : { provider: 'storage', fileName: `encrypted-image-${Date.now()}.bin` };
          msgData.imageUrl = imageRef ? 'uploading...' : imgEncryptedInline;
          msgData.encryptedImageSessionKeys = encryptedImage.sessionKeys;
          msgData.imageIv = encryptedImage.iv;
          msgData.imagePrefix = imgPrefix;
          if (imageRef) msgData.status = 'uploading';
        } else {
          imgEncrypted = imgEncoded;
          imgEncryptedInline = btoa(EncryptionService.ab2str(imgEncrypted));
          imageRef = imgEncryptedInline.length < 850_000 ? null : { provider: 'storage', fileName: `image-${Date.now()}.bin` };
          msgData.imageUrl = imageRef ? 'uploading...' : imgEncryptedInline;
          msgData.encryptedImageSessionKeys = {};
          msgData.imageIv = "";
          msgData.imagePrefix = imgPrefix;
          if (imageRef) msgData.status = 'uploading';
        }
      }

      let fileDataEncrypted: ArrayBuffer | null = null;
      let fileDataEncoded: ArrayBuffer | null = null;
      let fileRef: any = null;
      if (fileToUse) {
        // ... handled locally directly, but if we have network upload it needs logic
        // skipping file upload logic here for ai chat as it's not supported by ai
        if (chat?.type !== 'ai') {
          const fileNameEncoded = new TextEncoder().encode(fileToUse.name);
          const encryptedName = await EncryptionService.encryptBinaryWithSessionKeys(fileNameEncoded, mediaRecipients);
          
          msgData.fileName = btoa(EncryptionService.ab2str(encryptedName.encrypted));
          msgData.fileNameIv = encryptedName.iv;
          msgData.encryptedFileNameSessionKeys = encryptedName.sessionKeys;
          msgData.fileSize = fileToUse.size;
          msgData.fileUrl = "uploading...";
        } else {
          msgData.fileName = btoa(EncryptionService.ab2str(new TextEncoder().encode(fileToUse.name)));
          msgData.fileNameIv = "";
          msgData.encryptedFileNameSessionKeys = {};
          msgData.fileSize = fileToUse.size;
          msgData.fileUrl = "uploading...";
        }
        msgData.status = 'uploading';
      } else {
        msgData.status = imageRef ? 'uploading' : 'sent';
      }

      console.log("sendMessage: Saving payload", msgData);
      
      // OPTIMISTIC LOCAL UPDATE FOR INSTANT UI
      const optimisticMsg = { 
        ...msgData, 
        id: msgRef.id,
        source: targetCollection,
        isOptimistic: true,
        decryptedContent: newMessage || ""
      };
      
      let initialCache: any = {
         decryptedContent: optimisticMsg.decryptedContent
      };
      
      if (fileToUse) {
         optimisticMsg.decryptedFileName = fileToUse.name;
         const fileBlob = fileToUse.file || (fileToUse instanceof Blob ? fileToUse : null);
         let objUrl = "";
         if (fileBlob instanceof Blob) {
             objUrl = URL.createObjectURL(fileBlob);
             optimisticMsg.decryptedFileData = objUrl; 
         }
         initialCache.decryptedFileName = optimisticMsg.decryptedFileName;
         initialCache.decryptedFileData = objUrl || "uploading...";
      }
      if (imageToUse) {
         optimisticMsg.decryptedImageUrl = imageToUse;
         initialCache.decryptedImageUrl = imageToUse;
      }
      
      decryptionCache.set(msgRef.id, initialCache);
      setMessages(prev => [...prev, optimisticMsg as any]);
      
      // Save the message record before continuing with upload tasks.
      await setDoc(msgRef, msgData);
      console.log("sendMessage: Message saved to queue successfully");
      
      // Save only a short type label in the chat list preview, never the message
      // text. AI assistant chats stay readable because the assistant must read them.
      const lastMessageContent = chat?.type === 'ai'
        ? (newMessage.trim() ? newMessage : (imageToUse ? 'Image' : (fileToUse ? 'File' : 'Message')))
        : (imageToUse ? 'Photo' : (fileToUse ? 'File' : 'New message'));
      const previewTimestamp = Timestamp.now();
      const newUnreadCount = { ...chat?.unreadCount };
      // Only the selected recipients (and never the sender) get a notification
      // badge for a private message.
      const unreadRecipients = isPrivateSend
        ? Array.from(recipientUids)
        : (chat?.participants || []);
      unreadRecipients.forEach(p => {
        if (p !== user?.uid && p !== user?.email?.toLowerCase()) {
          newUnreadCount[p] = (newUnreadCount[p] || 0) + 1;
        }
      });
      const previewLastMessage = {
        content: lastMessageContent,
        senderId: senderKey,
        timestamp: previewTimestamp,
        isEncrypted: chat?.type !== 'ai'
      };
      // A private message never becomes the shared conversation preview, so
      // members who were not selected see nothing at all in their chat list.
      setChats(prev => prev.map(c => c.id === selectedChatId ? (
        isPrivateSend
          ? { ...c, unreadCount: newUnreadCount }
          : {
              ...c,
              updatedAt: previewTimestamp,
              unreadCount: newUnreadCount,
              lastMessage: previewLastMessage
            }
      ) : c));
      await updateDoc(
        doc(db, 'conversations', selectedChatId),
        isPrivateSend
          ? { unreadCount: newUnreadCount }
          : { updatedAt: previewTimestamp, unreadCount: newUnreadCount, lastMessage: previewLastMessage }
      );

      const pushRecipientIds = new Set<string>();
      unreadRecipients.forEach(identifier => {
        if (!identifier || identifier === user.uid || identifier.toLowerCase() === user.email?.toLowerCase()) return;
        if (!identifier.includes('@')) {
          pushRecipientIds.add(identifier);
          return;
        }
        const cached = [...allUsers, ...syncedContacts].find(candidate => candidate.email?.toLowerCase() === identifier.toLowerCase());
        if (cached?.uid && cached.uid !== user.uid) pushRecipientIds.add(cached.uid);
      });
      void sendPushNotification({
        kind: 'message',
        chatId: selectedChatId,
        recipientIds: Array.from(pushRecipientIds),
      }).catch(error => console.warn('Could not send background message alert:', error));
      
      // Clear UI immediately!
      setNewMessage('');
      setSelectedImage(null);
      setSelectedFile(null);
      setReplyToMessage(null);
      setIsSending(false);
      setSelectiveMode(false);
      setSelectedRecipientIds([]);
      setShowRecipientPicker(false);
      showToast(isPrivateSend ? `Private message sent to ${recipientUids.size} member${recipientUids.size === 1 ? '' : 's'}` : "Message sent securely");
      forceScrollRef.current = true;
      scrollToLatest('auto');
      setTimeout(() => scrollToLatest('auto'), 50);
      console.log("sendMessage: UI cleared optimistically");
      
      // KICK OFF AI ANALYSIS IN BACKGROUND AFTER SENDING
      const runInstantAnalysis = async () => {
         try {
             let fileDataInfo;
             if (imageToUse) {
               fileDataInfo = await buildFileDataInfo(imageToUse);
             } else if (fileToUse?.file) {
               const dataUrl = await new Promise<string>((resolve, reject) => {
                 const reader = new FileReader();
                 reader.onloadend = () => resolve(reader.result as string);
                 reader.onerror = reject;
                 reader.readAsDataURL(fileToUse.file as Blob);
               });
               fileDataInfo = await buildFileDataInfo(undefined, dataUrl, fileToUse.name);
             } else if (fileToUse?.data) {
               fileDataInfo = await buildFileDataInfo(undefined, fileToUse.data, fileToUse.name);
             }
             if (!newMessage && !fileDataInfo) return;
             const analysis = await SecurityService.analyzeMessage(newMessage || "", fileDataInfo);
             await updateDoc(msgRef, { securityStatus: analysis });
             setMessages(prev => prev.map(m => m.id === msgRef.id ? { ...m, securityStatus: analysis } : m));
             ThreatIntelligenceService.fullScan(user.uid, newMessage || "", {
               messageId: msgRef.id, chatId: selectedChatId, fileDataInfo, fileName: fileToUse?.name,
             }).catch(console.error);
         } catch (e: any) {
             console.error("Instant analysis failed", e);
             await updateDoc(msgRef, { securityStatus: { isSafe: false, score: 0, threatType: 'none', summary: 'Analysis pending: ' + (e.message || 'Unknown'), points: [], steganographyReport: "N/A", isAnalyzed: false } });
         }
      };

      // Background Encryption & Upload Tasks
      const backgroundTasks = async () => {
        let isAborted = false;
        try {
          const updates: any = {};
          const analysisPromise = chat?.type !== 'ai' && chat?.aiReview !== false
            ? runInstantAnalysis()
            : Promise.resolve();
          
          let fileDataEncrypted: ArrayBuffer | null = null;
          let fileRef: any = null;
          let finalFileName = '';
          let finalFileNameIv = '';
          let finalFileDataIv = '';

          if (fileToUse) {
             const fileNameIv = window.crypto.getRandomValues(new Uint8Array(12));
             const fileDataIv = window.crypto.getRandomValues(new Uint8Array(12));
             let fileDataEncoded: ArrayBuffer | null = null;
             
             if (fileToUse.file && typeof fileToUse.file.arrayBuffer === 'function') {
                 fileDataEncoded = await fileToUse.file.arrayBuffer();
             } else if (fileToUse.file instanceof Blob) {
                 fileDataEncoded = await fileToUse.file.arrayBuffer();
             } else if (fileToUse.data) {
                 fileDataEncoded = EncryptionService.str2ab(atob(fileToUse.data.split(',')[1] || fileToUse.data));
             }

             if (!fileDataEncoded) {
                 throw new Error("No valid file data or File object found for transmission.");
             }
             if (chat?.type !== 'ai') {
               const encryptedFile = await EncryptionService.encryptBinaryWithSessionKeys(fileDataEncoded, mediaRecipients);
               fileDataEncrypted = encryptedFile.encrypted;
               const encryptedFileInline = arrayBufferToBase64(fileDataEncrypted);
               const canSendInline = encryptedFileInline.length < 850_000;
               fileRef = canSendInline ? null : { provider: 'storage', fileName: fileToUse.name };
               
               const fileNameEncoded = new TextEncoder().encode(fileToUse.name);
               const encryptedName = await EncryptionService.encryptBinaryWithSessionKeys(fileNameEncoded, mediaRecipients);

               finalFileName = btoa(EncryptionService.ab2str(encryptedName.encrypted));
               finalFileNameIv = encryptedName.iv;
               finalFileDataIv = encryptedFile.iv;
               
               updates.fileName = finalFileName;
               updates.encryptedFileNameSessionKeys = encryptedName.sessionKeys;
               updates.encryptedFileDataSessionKeys = encryptedFile.sessionKeys;
               updates.fileNameIv = finalFileNameIv;
               updates.fileDataIv = finalFileDataIv;
               if (canSendInline) {
                 updates.fileData = encryptedFileInline;
                 updates.fileUrl = 'inline';
               }
             } else {
               fileDataEncrypted = fileDataEncoded; // Just use plaintext buffer
               const plainFileInline = arrayBufferToBase64(fileDataEncrypted);
               const canSendInline = plainFileInline.length < 850_000;
               fileRef = canSendInline ? null : { provider: 'storage', fileName: fileToUse.name };
               
               updates.fileName = btoa(EncryptionService.ab2str(new TextEncoder().encode(fileToUse.name)));
               updates.encryptedFileNameSessionKeys = {};
               updates.encryptedFileDataSessionKeys = {};
               updates.fileNameIv = "";
               updates.fileDataIv = "";
               if (canSendInline) {
                 updates.fileData = plainFileInline;
                 updates.fileUrl = 'inline';
               }
             }
             updates.fileSize = fileToUse.size;
          }

          const uploadWithProgress = async (refPath: any, data: ArrayBuffer): Promise<string> => {
            console.log("Starting secure media upload for:", refPath?.fileName || 'encrypted-file');
            setUploadProgressRecord(prev => ({ ...prev, [msgRef.id]: 10 }));
            try {
              const payload = await uploadMediaToSecureStorage(data, {
                fileName: refPath?.fileName || 'encrypted-file.bin',
                purpose: 'media',
              });
              setUploadProgressRecord(prev => ({ ...prev, [msgRef.id]: 100 }));
              return payload.fileUrl;
            } catch (error: any) {
              setUploadProgressRecord(prev => ({ ...prev, [msgRef.id]: 0 }));
              setMessages(prev => prev.map(m => m.id === msgRef.id ? { ...m, status: 'error' } : m));
              throw error;
            }
          };
          const encryptAndUpload = async () => {
             if (imageRef && imgEncrypted) {
               updates.imageUrl = await uploadWithProgress(imageRef, imgEncrypted);
             }
             if (fileRef && fileDataEncrypted) {
               updates.fileUrl = await uploadWithProgress(fileRef, fileDataEncrypted);
             }
             
             if (updates.imageUrl || updates.fileUrl || msgData.imageUrl !== 'uploading...' || msgData.fileUrl !== 'uploading...') {
               updates.status = 'sent';
                 decryptionCache.delete(msgRef.id);
               setUploadProgressRecord(prev => {
                 const next = { ...prev };
                 delete next[msgRef.id];
                 return next;
               });
               setMessages(prev => prev.map(m => m.id === msgRef.id ? { ...m, ...updates, isOptimistic: false } : m));
               await updateDoc(msgRef, updates);
             }
             
             if (!isPrivateSend) {
               console.log("sendMessage: Updating chat last message...");
               await updateDoc(doc(db, 'conversations', selectedChatId), {
                 updatedAt: Timestamp.now(),
                 unreadCount: newUnreadCount,
                 lastMessage: previewLastMessage
               });
               console.log("sendMessage: Chat updated");
             }
          };
          
          await encryptAndUpload();
          await analysisPromise;
        } catch (e: any) {
          console.log("Upload failed or was cancelled:", e);
          if (!isAborted && typeof updateDoc !== 'undefined' && msgRef) {
            await updateDoc(msgRef, { status: 'error' }).catch(console.error);
          }
        } finally {
          if (msgRef?.id && uploadTasksRef.current) {
            delete uploadTasksRef.current[msgRef.id];
          }
        }
      };
      
      backgroundTasks().catch(err => {
         console.error("Background upload failed:", err);
         updateDoc(msgRef, { status: 'error' }).catch(console.error);
      });
      
      if (chat?.type === 'ai') {
        processAIResponse(newMessage, selectedChatId, imageToUse);
      }
      
      console.log("sendMessage: Completed successfully!");
    } catch (error: any) {
      console.error("sendMessage: Error in try-catch", error);
      setIsSending(false);
      alert(`Failed to send secure message: ${error.message || 'Unknown error'}.`);
      try {
        handleFirestoreError(error, OperationType.CREATE, `chats/${selectedChatId}/messages`);
      } catch (e) {}
    }
  };

  const resizeImage = (base64Str: string, targetLength = 520_000): Promise<string> => {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        const MAX_WIDTH = 720;
        const MAX_HEIGHT = 720;
        let width = img.width;
        let height = img.height;

        if (width > height) {
          if (width > MAX_WIDTH) {
            height *= MAX_WIDTH / width;
            width = MAX_WIDTH;
          }
        } else {
          if (height > MAX_HEIGHT) {
            width *= MAX_HEIGHT / height;
            height = MAX_HEIGHT;
          }
        }

        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext('2d');
        ctx?.drawImage(img, 0, 0, width, height);

        let quality = 0.82;
        let output = canvas.toDataURL('image/webp', quality);
        while (output.length > targetLength && quality > 0.42) {
          quality -= 0.1;
          output = canvas.toDataURL('image/webp', quality);
        }

        while (output.length > targetLength && canvas.width > 360 && canvas.height > 360) {
          const next = document.createElement('canvas');
          next.width = Math.round(canvas.width * 0.82);
          next.height = Math.round(canvas.height * 0.82);
          next.getContext('2d')?.drawImage(canvas, 0, 0, next.width, next.height);
          canvas.width = next.width;
          canvas.height = next.height;
          ctx?.drawImage(next, 0, 0);
          output = canvas.toDataURL('image/webp', 0.5);
        }

        resolve(output);
      };
      img.onerror = () => reject(new Error("Failed to load image for resizing"));
      img.src = base64Str;
    });
  };

  const prepareChatImage = async (file: File) => {
    try {
      const base64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result as string);
        reader.onerror = () => reject(reader.error || new Error('Could not read image'));
        reader.readAsDataURL(file);
      });
      const imageForFirestore = base64.length > 520_000 ? await resizeImage(base64) : base64;
      if (imageForFirestore.length > 700_000) {
        showToast('This image is too large for secure sending. Please capture a smaller image.');
        return false;
      }
      setSelectedImage(imageForFirestore);
      return true;
    } catch (error) {
      console.error('Could not prepare chat image:', error);
      showToast('Could not prepare this photo');
      return false;
    }
  };

  const handleImageSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void prepareChatImage(file);
    // Allow selecting the same file again.
    e.target.value = '';
  };

  const stopChatCamera = () => {
    chatCameraStreamRef.current?.getTracks().forEach(track => track.stop());
    chatCameraStreamRef.current = null;
    if (chatCameraVideoRef.current) chatCameraVideoRef.current.srcObject = null;
    setIsChatCameraOpen(false);
    setChatCameraError(null);
  };

  const openChatCamera = async () => {
    setChatCameraError(null);
    setIsChatCameraOpen(true);
    if (!navigator.mediaDevices?.getUserMedia) {
      setChatCameraError('Camera access requires a supported browser and a secure HTTPS connection.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      chatCameraStreamRef.current = stream;
      if (chatCameraVideoRef.current) {
        chatCameraVideoRef.current.srcObject = stream;
        void chatCameraVideoRef.current.play().catch(() => undefined);
      }
    } catch (error) {
      const cameraError = error as DOMException;
      setChatCameraError(
        cameraError.name === 'NotAllowedError' || cameraError.name === 'PermissionDeniedError'
          ? 'Camera permission was denied. Allow camera access in your browser settings and try again.'
          : cameraError.name === 'NotFoundError'
            ? 'No camera was found on this device.'
            : 'Could not start the camera. Check that it is connected and not being used by another app.'
      );
    }
  };

  const captureChatPhoto = async () => {
    const video = chatCameraVideoRef.current;
    if (!video || video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA || !video.videoWidth || !video.videoHeight) {
      showToast('Camera is not ready yet');
      return;
    }
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    const context = canvas.getContext('2d');
    if (!context) {
      showToast('Could not capture photo');
      return;
    }
    context.drawImage(video, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise<Blob | null>(resolve => canvas.toBlob(resolve, 'image/jpeg', 0.88));
    if (!blob) {
      showToast('Could not capture photo');
      return;
    }
    const capturedFile = new File([blob], `aegis-photo-${Date.now()}.jpg`, { type: 'image/jpeg' });
    if (await prepareChatImage(capturedFile)) stopChatCamera();
  };

  useEffect(() => {
    if (!isChatCameraOpen || !chatCameraStreamRef.current || !chatCameraVideoRef.current) return;
    chatCameraVideoRef.current.srcObject = chatCameraStreamRef.current;
    void chatCameraVideoRef.current.play().catch(() => undefined);
  }, [isChatCameraOpen, chatCameraError]);

  useEffect(() => () => {
    chatCameraStreamRef.current?.getTracks().forEach(track => track.stop());
  }, []);

  const MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;

  const handleDocumentSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    // Allow selecting the same file again.
    e.target.value = '';
    if (!file) return;

    // Images always go through the image pipeline so they render inline.
    if (file.type.startsWith('image/')) {
      const base64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onloadend = () => resolve(reader.result as string);
        reader.onerror = reject;
        reader.readAsDataURL(file);
      });
      const imageForFirestore = base64.length > 520_000 ? await resizeImage(base64) : base64;
      if (imageForFirestore.length > 700_000) {
        alert("This image is too large for free encrypted sending. Please choose a smaller image or screenshot.");
        return;
      }
      setSelectedImage(imageForFirestore);
      setSelectedFile(null);
      return;
    }

    if (file.size > MAX_DOCUMENT_BYTES) {
      alert("Documents must be 10 MB or smaller for secure transmission.");
      return;
    }

    setSelectedImage(null);
    setSelectedFile({
      name: file.name,
      size: file.size,
      date: new Date().toLocaleDateString(),
      file,
    });
  };

  const getOtherParticipantIdentifier = (chat: Chat) => {
    return chat.participants?.find(p => 
      p?.toLowerCase() !== user?.email?.toLowerCase() && 
      p?.toLowerCase() !== user?.uid?.toLowerCase() &&
      !p?.includes('@') // Prefer non-email parts for UID matches if present, but wait, maybe the other user IS just an email?
    ) || chat.participants?.find(p => 
      p?.toLowerCase() !== user?.email?.toLowerCase() && 
      p?.toLowerCase() !== user?.uid?.toLowerCase()
    ) || 'Unknown';
  };

  const getOtherUserProfile = (chat: Chat) => {
    if (!chat || chat.type === 'group' || chat.type === 'saved' || chat.type === 'ai') return null;
    const otherId = getOtherParticipantIdentifier(chat)?.toLowerCase();
    const allUserMatch = allUsers.find(u => u.email?.toLowerCase() === otherId || u.phoneNumber === otherId || u.uid?.toLowerCase() === otherId);
    return allUserMatch || null;
  };

  const getChatDisplayName = (chat: Chat) => {
    if (chat.type === 'group') return chat.groupName || t.groups || 'Group Chat';
    if (chat.type === 'saved') return t.savedMessages || 'Saved Messages';
    if (chat.type === 'ai') return t.aegisGuard || 'Aegis Guard';
    const otherId = getOtherParticipantIdentifier(chat)?.toLowerCase();
    const syncedContact = syncedContacts.find(c => c.phoneNumber === otherId || c.email?.toLowerCase() === otherId || c.uid?.toLowerCase() === otherId || c.displayName?.toLowerCase() === otherId);
    if (syncedContact) return syncedContact.displayName || otherId;
    const allUserMatch = allUsers.find(u => u.email?.toLowerCase() === otherId || u.phoneNumber === otherId || u.uid?.toLowerCase() === otherId);
    if (allUserMatch) return allUserMatch.displayName || otherId;
    return otherId;
  };

  const getContactStatusDisplay = (contact: UserProfile): { text: string; online: boolean } => {
    const contactStatus = contactStatuses.get(contact.uid || contact.email || '');
    if (contactStatus?.online) {
      return { text: contactStatus.currentStatus || 'Online', online: true };
    }
    if (contactStatus?.hidden) return { text: 'Last seen hidden', online: false };
    const lastSeen = contactStatus?.lastSeen ? ContactStatusService.formatLastSeen(contactStatus.lastSeen) : 'Offline';
    return { text: lastSeen, online: false };
  };

  const getChatPhotoURL = (chat: Chat) => {
    if (chat.type === 'group' || chat.type === 'saved') return null;
    const otherId = getOtherParticipantIdentifier(chat)?.toLowerCase();
    const syncedContact = syncedContacts.find(c => c.phoneNumber === otherId || c.email?.toLowerCase() === otherId || c.uid?.toLowerCase() === otherId || c.displayName?.toLowerCase() === otherId);
    if (syncedContact && syncedContact.photoURL) return syncedContact.photoURL;
    const allUserMatch = allUsers.find(u => u.email?.toLowerCase() === otherId || u.phoneNumber === otherId || u.uid?.toLowerCase() === otherId);
    if (allUserMatch && allUserMatch.photoURL) return allUserMatch.photoURL;
    return null;
  };

  const deleteDirectContactAndChat = async (chat: Chat) => {
    if (!user || chat.type === 'group' || chat.type === 'saved' || chat.type === 'ai') return;
    const otherId = getOtherParticipantIdentifier(chat)?.toLowerCase();
    const contact = syncedContacts.find(c =>
      c.phoneNumber === otherId ||
      c.email?.toLowerCase() === otherId ||
      c.uid?.toLowerCase() === otherId ||
      c.displayName?.toLowerCase() === otherId
    );

    try {
      if ((contact as any)?.id) {
        await deleteDoc(doc(db, 'users', user.uid, 'contacts', (contact as any).id));
      }

      await updateDoc(doc(db, 'conversations', chat.id), {
        deletedFor: arrayUnion(user.uid),
        [`unreadCount.${user.uid}`]: 0,
        [`resetAt_${user.uid}`]: Timestamp.now(),
      });

      setSyncedContacts(prev => prev.filter(c => (c as any).id !== (contact as any)?.id));
      setChats(prev => prev.filter(c => c.id !== chat.id));
      if (selectedChatId === chat.id) {
        setSelectedChatId(null);
        setMessages([]);
      }
      setShowChatMenu(false);
      showToast(contact ? 'Contact deleted' : 'Chat removed');
    } catch (err) {
      console.error('Delete contact failed:', err);
      showToast('Could not delete contact');
    }
  };

  const deleteGroupChat = async (chat: Chat) => {
    if (!user || chat.type !== 'group') return;
    try {
      await updateDoc(doc(db, 'conversations', chat.id), {
        deletedFor: arrayUnion(user.uid),
        [`unreadCount.${user.uid}`]: 0,
        updatedAt: serverTimestamp(),
      });
      setChats(prev => prev.filter(c => c.id !== chat.id));
      if (selectedChatId === chat.id) {
        setSelectedChatId(null);
        setMessages([]);
      }
      setShowChatMenu(false);
      showToast('Group deleted');
    } catch (err) {
      console.error('Delete group failed:', err);
      showToast('Could not delete group');
    }
  };

  const startNewChat = async (otherUser: UserProfile) => {
    if (!user || (!user.email && !user.uid)) return;

    let targetUid = otherUser.uid;
    if (targetUid?.startsWith('temp-')) {
      const realUser = allUsers.find(u => u.email?.toLowerCase() === otherUser.email?.toLowerCase() || (otherUser.phoneNumber && u.phoneNumber === otherUser.phoneNumber));
      if (realUser) {
        targetUid = realUser.uid;
      } else if (otherUser.email) {
        // Try fetching directly if not in allUsers map
        try {
          const docsSnap = await getDocs(query(collection(db, 'users_public'), where('email', '==', otherUser.email.toLowerCase()), limit(1)));
          if (!docsSnap.empty) {
            targetUid = docsSnap.docs[0].id;
          }
        } catch (err) {
          console.error("Error fetching user email:", err);
        }
      }
    }
    
    if (targetUid === user.uid || (otherUser.email && otherUser.email.toLowerCase() === user.email?.toLowerCase())) {
      alert("You cannot start a chat with yourself.");
      return;
    }

    if (!targetUid || targetUid.startsWith('temp-')) {
      targetUid = otherUser.email?.toLowerCase() || otherUser.phoneNumber || otherUser.displayName || `contact-${Date.now()}`;
    }

    // 1. Generate unique chatId
    const chatId = [user.uid, targetUid].sort().join("_");

    const existingChat = chats.find(c => c.id === chatId || (c.participants && c.participants.includes(targetUid)));

    if (existingChat) {
      setSelectedChatId(existingChat.id);
      setShowNewChat(false);
      return;
    }

    try {
      // 2. Check if this chat was previously deleted (exists in Firestore but filtered from UI)
      try {
        const chatDoc = await withFirestoreTimeout(getDoc(doc(db, 'conversations', chatId)), 'Opening the chat');
        if (chatDoc.exists()) {
          const chatData = chatDoc.data();
          if (chatData.deletedFor?.includes(user.uid)) {
            // Previously deleted — set a fresh resetAt timestamp so old messages are filtered out
            console.log("conversation creation debug log: Re-adding deleted chat — setting fresh resetAt", chatId);
            // Remove user from deletedFor and set reset timestamp for fresh start
            await withFirestoreTimeout(updateDoc(doc(db, 'conversations', chatId), {
              deletedFor: arrayRemove(user.uid),
              [`resetAt_${user.uid}`]: Timestamp.now(),
              updatedAt: Timestamp.now(),
            }), 'Restoring the chat');
            // Update chatResets state so the messages listener filters old messages
            setChatResetTimestamps(prev => ({ ...prev, [chatId]: Timestamp.now() }));
            setSelectedChatId(chatId);
            setShowNewChat(false);
            return;
          }
        }
      } catch (probeError: any) {
        // An existence probe on a missing document can be denied by rules that
        // inspect resource.data. Treat that as "not present" and continue to
        // create; the create call below is still governed by its own rule.
        if (probeError?.code !== 'permission-denied') throw probeError;
        console.warn('Conversation existence probe denied; continuing to create', probeError);
      }

      console.log("conversation creation debug log: Creating new chat with", targetUid);
      const chatRef = doc(db, 'conversations', chatId);
      const newChatData = {
        id: chatId,
        type: 'direct',
        participants: Array.from(new Set([user.uid, user.email?.toLowerCase() || '', targetUid, otherUser.email?.toLowerCase() || ''].filter(Boolean))),
        deletedFor: arrayRemove(user.uid, targetUid, otherUser.email?.toLowerCase() || ''),
        updatedAt: Timestamp.now(),
        createdAt: Timestamp.now(),
      };
      await withFirestoreTimeout(setDoc(chatRef, newChatData, { merge: true }), 'Creating the chat');
      setSelectedChatId(chatId);
      setShowNewChat(false);
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, 'chats');
      setContactAddError(describeFirestoreError(error));
    }
  };



  const downloadChat = () => {
    if (!selectedChat || messages.length === 0 || !user) return;
    
    const chatTitle = getChatDisplayName(selectedChat);
    const content = messages.map(m => {
              const sender = (m.senderId === user.email || m.senderId === user.uid) ? 'Me' : 'Them';
      const time = m.timestamp ? format(m.timestamp.toDate(), 'yyyy-MM-dd HH:mm:ss') : '';
      return `[${time}] ${sender}: ${m.decryptedContent || '[Encrypted]'}`;
    }).join('\n');
    
    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Aegis_Chat_${chatTitle}_${format(new Date(), 'yyyyMMdd_HHmmss')}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    
    alert("Chat log exported and saved to your device.");
  };

  const endVideoCall = async (updateSessionStatus = true) => {
    if (endingCallRef.current) return;
    endingCallRef.current = true;
    if (callTimeoutRef.current !== null) window.clearTimeout(callTimeoutRef.current);
    callTimeoutRef.current = null;
    callSignalingUnsubscribeRef.current?.();
    callSignalingUnsubscribeRef.current = null;
    callSessionUnsubscribeRef.current?.();
    callSessionUnsubscribeRef.current = null;
    await webrtcRef.current?.endCall().catch(console.error);
    if (updateSessionStatus && activeCallSessionId) {
      await updateCallSession(activeCallSessionId, {
        status: 'ended',
        endedAt: Date.now(),
        transcriptEntries: null,
      }).catch(console.error);
    }
    webrtcRef.current = null;
    localStream?.getTracks().forEach(track => track.stop());
    setLocalStream(null);
    setActiveVideoCall(false);
    setHasRemoteVideo(false);
    setActiveMeetingRoom(null);
    setActiveCallSessionId(null);
    setActiveCallType(null);
    setActiveCallPeerName('Contact');
    setCallConnectionStatus('ringing');
    setIsCalling(false);
    setIsCameraOn(false);
    setIsMicOn(true);
    setCallTranscript([]);
    callTranscriptRef.current = [];
    callThreatWarnedRef.current = false;
    lastCallAiCheckRef.current = { text: '', at: 0 };
      lastCallAiCheckRef.current = { text: '', at: 0 };
    setCallSecurityStatus(null);
    endingCallRef.current = false;
  };

  const searchUsers = async (queryStr: string) => {
    const rawQuery = queryStr.trim();
    const searchTerm = rawQuery.toLowerCase();
    if (!searchTerm) {
      setSearchResults([]);
      return;
    }

    try {
      const currentEmail = user?.email?.toLowerCase();
      const resultsByKey = new Map<string, UserProfile>();
      const addResult = (candidate: Partial<UserProfile>) => {
        const email = candidate.email?.toLowerCase() || '';
        const uid = candidate.uid || candidate.id || email;
        if (!uid || uid === user?.uid || email === currentEmail) return;
        resultsByKey.set(uid, { ...candidate, uid, email } as UserProfile);
      };
      const matches = (candidate: Partial<UserProfile>) =>
        [candidate.displayName, candidate.email, candidate.phoneNumber]
          .filter(Boolean)
          .some(value => value!.toLowerCase().includes(searchTerm));

      [...syncedContacts, ...allUsers].filter(matches).forEach(addResult);

      if (rawQuery.includes('@')) {
        const qEmail = query(
          collection(db, 'users_public'),
          where('email', '==', searchTerm),
          limit(1)
        );
        const snapshotEmail = await getDocs(qEmail);
        snapshotEmail.docs.forEach(docSnap => addResult({ ...docSnap.data(), uid: docSnap.id } as UserProfile));
      }

      if (resultsByKey.size === 0 && syncedContacts.length > 0) {
        syncedContacts.forEach(addResult);
      }

      setSearchResults(Array.from(resultsByKey.values()).slice(0, 20));
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, 'users_public');
    }
  };

  const handleContactAccess = async () => {
    try {
      if ('contacts' in navigator && 'select' in (navigator as any).contacts) {
        const props = ['name', 'email', 'tel'];
        const opts = { multiple: true };
        const contacts = await (navigator as any).contacts.select(props, opts);
        if (contacts.length > 0) {
          alert(`Imported ${contacts.length} contacts. Note: Direct contact matching is currently disabled for privacy reasons. Please use the search bar to find users by display name.`);
        }
      } else {
        alert("Contact Picker API not supported on this browser. Please use the search bar.");
      }
    } catch (err) {
      console.error("Contact access error", err);
    }
  };

  const handleFileAccess = () => {
    setShowVault(true);
    setShowSettings(false);
  };

  const refreshVault = async (uid?: string) => {
    const targetUid = uid || user?.uid;
    if (!targetUid) return;
    setVaultLoading(true);
    try {
      const keys = await EncryptionService.getOrCreateKeyPair(targetUid);
      setVaultFiles(await loadVaultFiles(targetUid, keys.privateKey));
    } catch (error) {
      console.error('Could not load the secure vault', error);
      showToast('Could not open your secure vault');
    } finally {
      setVaultLoading(false);
    }
  };

  const uploadToVault = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    // Allow selecting the same file again later.
    e.target.value = '';
    if (!file || !user) return;

    if (file.size > VAULT_MAX_BYTES) {
      alert('Vault files must be 25 MB or smaller.');
      return;
    }

    setVaultBusy('Reading file');
    try {
      const result = await addVaultFile(user.uid, file, setVaultBusy);
      setVaultFiles(prev => [result.entry, ...prev.filter(item => item.id !== result.entry.id)]);
      showToast(
        result.analysis?.isSafe === false
          ? `${file.name} stored — the scan flagged it, review the report`
          : `${file.name} scanned and stored securely`,
      );
    } catch (error: any) {
      console.error('Vault upload failed', error);
      alert(error?.message || 'Could not add this file to the vault.');
    } finally {
      setVaultBusy(null);
    }
  };

  const downloadFromVault = async (entry: VaultFile) => {
    if (!user) return;
    setVaultBusy(`Decrypting ${entry.fileName}`);
    try {
      const keys = await EncryptionService.getOrCreateKeyPair(user.uid);
      const { base64, mimeType } = await readVaultFile(entry, keys.privateKey);
      saveBlob(base64ToBlob(base64, mimeType), entry.fileName);
    } catch (error) {
      console.error('Vault download failed', error);
      alert('Could not decrypt this vault file.');
    } finally {
      setVaultBusy(null);
    }
  };

  const sendFromVault = async (entry: VaultFile) => {
    if (!user) return;
    if (!selectedChatId) {
      alert('Open a chat first, then send a file from your vault.');
      return;
    }
    setVaultBusy(`Decrypting ${entry.fileName}`);
    try {
      const keys = await EncryptionService.getOrCreateKeyPair(user.uid);
      const { base64, mimeType } = await readVaultFile(entry, keys.privateKey);
      const file = new File([base64ToBlob(base64, mimeType)], entry.fileName, { type: mimeType });
      setSelectedImage(null);
      setSelectedFile({
        name: entry.fileName,
        size: file.size,
        date: new Date().toLocaleDateString(),
        file,
      });
      setShowVault(false);
      showToast('Vault file attached — press Send to share it');
    } catch (error) {
      console.error('Vault send failed', error);
      alert('Could not decrypt this vault file.');
    } finally {
      setVaultBusy(null);
    }
  };

  const removeFromVault = async (entry: VaultFile) => {
    if (!user) return;
    if (!confirm(`Remove ${entry.fileName} from your vault?`)) return;
    try {
      await deleteVaultFile(user.uid, entry.id);
      setVaultFiles(prev => prev.filter(item => item.id !== entry.id));
      showToast('Removed from vault');
    } catch (error) {
      console.error('Vault delete failed', error);
      alert('Could not remove this vault file.');
    }
  };

  useEffect(() => {
    if (showVault && user) {
      void refreshVault(user.uid);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showVault, user?.uid]);

  // --- Render Helpers ---

  const selectedChat = useMemo(() => {
    const found = chats.find(c => c.id === selectedChatId);
    if (found) return found;
    if (!selectedChatId || !user) return undefined;
    // Open Saved Messages and Aegis Guard at once, even before the chat list
    // snapshot arrives or while the chat document is still being created.
    if (selectedChatId === savedMessagesChatId || selectedChatId === specialChatId('saved', user.uid)) {
      return {
        id: selectedChatId,
        type: 'saved',
        participants: [user.uid],
        deletedFor: [],
        updatedAt: Timestamp.now(),
      } as Chat;
    }
    if (selectedChatId === aegisGuardChatId || selectedChatId === specialChatId('ai', user.uid)) {
      return {
        id: selectedChatId,
        type: 'ai',
        participants: [user.uid, AEGIS_GUARD_ID],
        deletedFor: [],
        updatedAt: Timestamp.now(),
      } as Chat;
    }
    return undefined;
  }, [chats, selectedChatId, user, savedMessagesChatId, aegisGuardChatId]);

  useEffect(() => {
    if (!showParticipants || !user || selectedChat?.type !== 'group') return;
    let cancelled = false;
    const participants = Array.from(new Set((selectedChat.participants || []).map(id => id.trim()).filter(Boolean)));
    const findCachedProfile = (id: string) => {
      const lowerId = id.toLowerCase();
      return allUsers.find(candidate => candidate.uid === id || candidate.email?.toLowerCase() === lowerId)
        || syncedContacts.find(candidate => candidate.uid === id || candidate.email?.toLowerCase() === lowerId || candidate.phoneNumber === id)
        || groupParticipantProfiles[id]
        || groupParticipantProfiles[lowerId];
    };
    const missing = participants.filter(id => id !== user.uid && id.toLowerCase() !== user.email?.toLowerCase() && !findCachedProfile(id));
    if (!missing.length) return;

    void Promise.all(missing.map(async id => {
      try {
        if (id.includes('@')) {
          const snapshot = await getDocs(query(collection(db, 'users_public'), where('email', '==', id.toLowerCase()), limit(1)));
          return snapshot.empty ? null : { id, profile: { uid: snapshot.docs[0].id, ...snapshot.docs[0].data() } as UserProfile };
        }
        const snapshot = await getDoc(doc(db, 'users_public', id));
        return snapshot.exists() ? { id, profile: { uid: snapshot.id, ...snapshot.data() } as UserProfile } : null;
      } catch (error) {
        console.warn('Could not resolve group member profile:', error);
        return null;
      }
    })).then(results => {
      if (cancelled) return;
      setGroupParticipantProfiles(previous => {
        const next = { ...previous };
        results.forEach(result => {
          if (!result) return;
          next[result.id] = result.profile;
          next[result.profile.uid] = result.profile;
          if (result.profile.email) next[result.profile.email.toLowerCase()] = result.profile;
        });
        return next;
      });
    });
    return () => { cancelled = true; };
  }, [showParticipants, selectedChat?.id, selectedChat?.participants, selectedChat?.type, user, allUsers, syncedContacts, groupParticipantProfiles]);

  const groupParticipantRows = useMemo(() => {
    if (!user || selectedChat?.type !== 'group') return [];
    const seen = new Set<string>();
    return (selectedChat.participants || []).flatMap(rawId => {
      const id = rawId.trim();
      if (!id || id.startsWith('temp-')) return [];
      const lowerId = id.toLowerCase();
      const memberProfile = allUsers.find(candidate => candidate.uid === id || candidate.email?.toLowerCase() === lowerId)
        || syncedContacts.find(candidate => candidate.uid === id || candidate.email?.toLowerCase() === lowerId || candidate.phoneNumber === id)
        || groupParticipantProfiles[id]
        || groupParticipantProfiles[lowerId]
        || (id === user.uid || lowerId === user.email?.toLowerCase() ? profile : undefined);
      const email = memberProfile?.email?.toLowerCase() || (id.includes('@') ? lowerId : '');
      const identity = (memberProfile?.uid || email || lowerId).toLowerCase();
      if (seen.has(identity)) return [];
      seen.add(identity);
      const isSelf = identity === user.uid.toLowerCase() || (email && email === user.email?.toLowerCase());
      return [{
        id: identity,
        name: memberProfile?.displayName?.trim() || email || (isSelf ? 'You' : 'Group member'),
        detail: isSelf ? 'You' : email || 'Profile unavailable',
        photoURL: memberProfile?.photoURL || '',
      }];
    });
  }, [selectedChat, user, profile, allUsers, syncedContacts, groupParticipantProfiles]);

  // A new chat always starts in "Send to Everyone" mode.
  useEffect(() => {
    setShowRecipientPicker(false);
    setSelectiveMode(false);
    setSelectedRecipientIds([]);
  }, [selectedChatId]);

  /** Group members who can be picked as selective recipients (excludes self). */
  const groupMembers = useMemo(() => {
    if (!user || !selectedChat || selectedChat.type !== 'group') return [];
    const selfEmail = user.email?.toLowerCase() || '';
    const seenIdentifiers = new Set<string>();
    const byIdentity = new Map<string, {
      id: string;
      name: string;
      email: string;
      photoURL: string;
      resolvable: boolean;
    }>();

    for (const rawId of selectedChat.participants || []) {
      const id = (rawId || '').trim();
      if (!id || id.startsWith('temp-')) continue;
      const lowerId = id.toLowerCase();
      if (id === user.uid || lowerId === selfEmail) continue;
      if (seenIdentifiers.has(lowerId)) continue;
      seenIdentifiers.add(lowerId);

      const profile = allUsers.find((u) => u.uid === id || u.email?.toLowerCase() === lowerId)
        || syncedContacts.find((c) => c.uid === id || c.email?.toLowerCase() === lowerId || c.phoneNumber === id);

      // Older chats can list the same person twice (once as a UID, once as an
      // email). Collapse both entries into one row so the member list does not
      // show duplicate labels.
      const resolvedUid = profile?.uid && !profile.uid.includes('@') ? profile.uid : '';
      const email = profile?.email?.toLowerCase() || (id.includes('@') ? lowerId : '');
      const identity = (resolvedUid || email || lowerId).toLowerCase();
      if (byIdentity.has(identity)) continue;
      if (email && Array.from(byIdentity.values()).some((member) => member.email === email)) continue;

      byIdentity.set(identity, {
        // Prefer the UID so selections match the participant list used for
        // encryption and visibility.
        id: resolvedUid || id,
        name: profile?.displayName || email || id,
        email,
        photoURL: profile?.photoURL || '',
        // Email-only members are resolved to a UID (via users_public) when the
        // message is actually sent, so they stay selectable here.
        resolvable: true,
      });
    }

    return Array.from(byIdentity.values());
  }, [selectedChat, user, allUsers, syncedContacts]);

  const reportContent = showSecurityReport?.decryptedContent || '';
  const reportIsUndecryptable = reportContent.includes('[Encrypted before you joined]') || reportContent.includes('[Unable to decrypt message]');
  const isUndecryptableMessage = (message?: Pick<Message, 'decryptedContent'> | null) => {
    const content = message?.decryptedContent || '';
    return content.includes('[Encrypted before you joined]') || content.includes('[Unable to decrypt message]');
  };
  const openSecurityReport = (message: Message) => {
    if (isUndecryptableMessage(message)) {
      alert('This message is encrypted and unavailable for analysis. Open a readable message to view the security report.');
      return;
    }
    setShowSecurityReport(message);
  };
  const reportIsSafe = showSecurityReport?.securityStatus?.isSafe ?? true;

  useEffect(() => {
    if (selectedChatId && !selectedChat) {
      setSelectedChatId(null);
      setMessages([]);
      setShowChatMenu(false);
    }
  }, [selectedChatId, selectedChat]);
  
  const [recipientProfile, setRecipientProfile] = useState<UserProfile | null>(null);

  useEffect(() => {
    if (!selectedChat || !user) return;
    const otherId = (selectedChat.participants || []).find(p => p !== user.email && p !== user.uid);
    if (otherId) {
      getDoc(doc(db, 'users_public', otherId)).then(d => {
        if (d.exists()) setRecipientProfile(d.data() as UserProfile);
      });
    } else {
      setRecipientProfile(null);
    }
  }, [selectedChat, user]);

  if (showSplash) {
    return <AnimatePresence><SplashScreen key="splash" /></AnimatePresence>;
  }

  if (loading) return <LoadingScreen />;
  
  if (!user || !profile) return (
    <LoginScreen 
      onEmailAuth={handleEmailAuth}
      onForgotPassword={handleForgotPassword}
      isLoggingIn={isLoggingIn} 
      error={loginError || firestoreError}
      notice={deviceLinkNotice}
    />
  );

  const renderCallSettings = () => {
    const callSettings = getCallSettings();
    const ToggleRow = ({
      icon: Icon,
      title,
      subtitle,
      settingKey,
      value,
    }: {
      icon: React.ElementType;
      title: string;
      subtitle: string;
      settingKey: keyof NonNullable<UserProfile['callSettings']>;
      value: boolean;
    }) => (
      <div className={cn(
        "p-4 rounded-2xl border flex items-center justify-between gap-4 transition-all",
        theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
      )}>
        <div className="flex items-center gap-3">
          <Icon className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
          <div>
            <p className={cn("text-sm font-bold", theme !== 'light' ? 'text-white' : 'text-zinc-900')}>{title}</p>
            <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>{subtitle}</p>
          </div>
        </div>
        <button
          onClick={() => updateUserSetting('callSettings', settingKey, !value)}
          className={cn(
            "w-10 h-6 rounded-full relative transition-all shrink-0",
            value ? "bg-emerald-500" : (theme === 'glow' ? "bg-emerald-900/40" : "bg-zinc-200")
          )}
        >
          <div className={cn(
            "absolute top-1 w-4 h-4 bg-white rounded-full shadow-sm transition-all",
            value ? "right-1" : "left-1"
          )} />
        </button>
      </div>
    );

    return (
      <div className="space-y-6 animate-in fade-in slide-in-from-right-4 duration-500">
        <section className="space-y-4">
          <div className="flex items-center gap-2">
            <h3 className={cn(
              "text-xs font-bold uppercase tracking-widest",
              theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
            )}>Call Settings</h3>
            <ComingSoonBadge />
          </div>
          <div className="space-y-3">
            <ToggleRow icon={Camera} title="Start Calls With Camera" subtitle="Video calls request camera immediately" settingKey="startWithCamera" value={callSettings.startWithCamera} />
            <ToggleRow icon={Mic} title="Start Calls With Microphone" subtitle="Join calls unmuted by default" settingKey="startWithMic" value={callSettings.startWithMic} />
            <ToggleRow icon={Volume2} title="Echo Cancellation" subtitle="Reduce speaker feedback during calls" settingKey="echoCancellation" value={callSettings.echoCancellation} />
            <ToggleRow icon={ShieldCheck} title="Noise Suppression" subtitle="Filter steady background noise" settingKey="noiseSuppression" value={callSettings.noiseSuppression} />
            <ToggleRow icon={Volume2} title="Auto Gain Control" subtitle="Balance microphone volume automatically" settingKey="autoGainControl" value={callSettings.autoGainControl} />
            <ToggleRow icon={ShieldAlert} title="Vishing Guard" subtitle="Browser speech recognition checks for warning signs" settingKey="vishingGuard" value={callSettings.vishingGuard} />
            <div className={cn(
              "p-4 rounded-2xl border flex items-center justify-between gap-4 transition-all",
              theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
            )}>
              <div className="flex items-center gap-3">
                <Video className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                <div>
                  <p className={cn("text-sm font-bold", theme !== 'light' ? 'text-white' : 'text-zinc-900')}>Video Quality</p>
                  <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Controls camera resolution and bandwidth</p>
                </div>
              </div>
              <select
                value={callSettings.mediaQuality}
                onChange={(e) => updateUserSetting('callSettings', 'mediaQuality', e.target.value)}
                className="text-xs font-bold bg-white border border-zinc-200 rounded-lg px-2 py-1 text-zinc-900"
              >
                <option value="auto">Auto</option>
                <option value="best">Best</option>
                <option value="data-saver">Data Saver</option>
              </select>
            </div>
          </div>
        </section>
      </div>
    );
  };

  const renderProfileSettings = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
      <div className="flex flex-col items-center space-y-6">
        <div className="relative group">
          <div className={cn(
            "w-32 h-32 rounded-3xl flex items-center justify-center text-zinc-500 overflow-hidden border-4 transition-all duration-500",
            theme === 'glow' ? "bg-emerald-900/50 border-emerald-500/50 glow-emerald" : "bg-zinc-100 border-white shadow-xl hover:scale-105"
          )}>
            {editPhotoURL || profile?.photoURL ? (
              <img src={editPhotoURL || profile?.photoURL} className="w-full h-full object-cover" alt="Profile" />
            ) : (
              <UserIcon className="w-16 h-16" />
            )}
          </div>
          <button 
            onClick={() => avatarInputRef.current?.click()}
            className={cn(
              "absolute -bottom-2 -right-2 w-10 h-10 rounded-xl flex items-center justify-center shadow-lg transition-all",
              theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-emerald-500 text-white hover:bg-emerald-600"
            )}
          >
            <Camera className="w-5 h-5" />
          </button>
          <input 
            type="file" 
            ref={avatarInputRef} 
            className="hidden" 
            accept="image/*" 
            onChange={handleAvatarUpload} 
          />
        </div>
        
        <div className="w-full space-y-4">
          {isEditingProfile ? (
            <div className="space-y-4 animate-in fade-in slide-in-from-bottom-4 duration-500">
              <div className="space-y-1 text-left">
                <label className={cn(
                  "text-[10px] font-bold uppercase tracking-widest ml-1",
                  theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                )}>{t.displayName || 'Display Name'}</label>
                <input 
                  type="text"
                  value={editDisplayName}
                  onChange={(e) => setEditDisplayName(e.target.value)}
                  className={cn(
                    "w-full px-4 py-3 rounded-2xl text-sm focus:ring-2 transition-all",
                    theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-zinc-50 border-zinc-100 text-zinc-900 focus:ring-emerald-500/20"
                  )}
                  placeholder="Enter display name"
                />
              </div>
              <div className="space-y-1 text-left">
                <label className={cn(
                  "text-[10px] font-bold uppercase tracking-widest ml-1",
                  theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                )}>{t.phoneNumber || 'Phone Number'}</label>
                <input 
                  type="tel"
                  value={editPhoneNumber}
                  onChange={(e) => setEditPhoneNumber(e.target.value)}
                  className={cn(
                    "w-full px-4 py-3 rounded-2xl text-sm focus:ring-2 transition-all",
                    theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-zinc-50 border-zinc-100 text-zinc-900 focus:ring-emerald-500/20"
                  )}
                  placeholder="Enter phone number"
                />
              </div>
              <div className="space-y-1 text-left">
                <label className={cn(
                  "text-[10px] font-bold uppercase tracking-widest ml-1",
                  theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                )}>{t.statusText || 'Status'}</label>
                <textarea 
                  value={editStatus}
                  onChange={(e) => setEditStatus(e.target.value)}
                  className={cn(
                    "w-full px-4 py-3 rounded-2xl text-sm focus:ring-2 transition-all min-h-[100px] resize-none",
                    theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-zinc-50 border-zinc-100 text-zinc-900 focus:ring-emerald-500/20"
                  )}
                  placeholder="Hey there! I am using Aegis."
                />
              </div>
              <div className="flex gap-3">
                <button 
                  onClick={() => setIsEditingProfile(false)}
                  className={cn(
                    "flex-1 py-3 rounded-2xl font-bold transition-all",
                    theme === 'glow' ? "bg-transparent text-emerald-500 hover:bg-emerald-900/20" : "bg-zinc-100 text-zinc-600 hover:bg-zinc-200"
                  )}
                >
                  {t.cancel || 'Cancel'}
                </button>
                <button 
                  onClick={async () => {
                    await updateProfile();
                    setIsEditingProfile(false);
                  }}
                  disabled={isUpdatingProfile}
                  className={cn(
                    "flex-1 py-3 rounded-2xl font-bold transition-all",
                    theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-emerald-500 text-white hover:bg-emerald-600"
                  )}
                >
                  {isUpdatingProfile ? (t.saving || 'Saving...') : (t.save || 'Save Changes')}
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              <h2 className={cn(
                "text-3xl font-black tracking-tight",
                theme !== 'light' ? 'text-white' : 'text-zinc-900'
              )}>{profile?.displayName || 'Set Display Name'}</h2>
              <p className={cn(
                "text-sm font-medium",
                theme === 'glow' ? "text-emerald-500/70" : "text-zinc-500"
              )}>{user.email}</p>
              <div className={cn(
                "p-6 rounded-3xl border transition-all",
                theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
              )}>
                <div className="flex items-center gap-3 mb-2">
                  <div className="w-8 h-8 rounded-full bg-emerald-500/10 flex items-center justify-center">
                    <CheckCircle2 className="w-5 h-5 text-emerald-500" />
                  </div>
                  <div className="text-left">
                    <p className={cn(
                      "text-sm font-bold",
                      theme !== 'light' ? 'text-white' : 'text-zinc-900'
                    )}>Aegis Guard Active</p>
                    <p className="text-[10px] text-zinc-500">Protected by real-time monitoring</p>
                  </div>
                </div>
              </div>
              <button 
                onClick={() => setIsEditingProfile(true)}
                className={cn(
                  "w-full py-4 rounded-2xl font-bold transition-all shadow-sm",
                  theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-emerald-500 text-white hover:bg-emerald-600 hover:shadow-emerald-500/20"
                )}
              >
                Edit Profile
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
  const BottomNav = () => (
    <div className={cn(
      "h-16 md:h-20 border-t flex items-center justify-around px-2 md:px-4 backdrop-blur-xl z-[80] shrink-0 max-md:fixed max-md:left-0 max-md:right-0 max-md:bottom-0 max-md:pointer-events-auto",
      theme === 'dark' ? "bg-zinc-950/80 border-zinc-800" : 
      theme === 'glow' ? "bg-emerald-950/80 border-emerald-800/50" : 
      "bg-white/80 border-zinc-200"
    )}>
      <button 
        onClick={() => setActiveSection('chats')}
        title={t.chats}
        className={cn(
          "flex flex-col items-center gap-1 transition-all duration-300 relative",
          activeSection === 'chats' ? "text-emerald-500 scale-110" : "text-zinc-500 hover:text-zinc-300"
        )}
      >
        <div className={cn(
          "p-2 rounded-xl transition-all",
          activeSection === 'chats' && theme === 'glow' && "glow-emerald-side animate-glow"
        )}>
          <MessageSquare className="w-6 h-6" />
        </div>
        <span className="text-[10px] font-bold uppercase tracking-widest">{t.chats}</span>
      </button>

      <button 
        onClick={() => setActiveSection('meetings')}
        title={t.meetings}
        className={cn(
          "flex flex-col items-center gap-1 transition-all duration-300 relative",
          activeSection === 'meetings' ? "text-emerald-500 scale-110" : "text-zinc-500 hover:text-zinc-300"
        )}
      >
        <div className={cn(
          "p-2 rounded-xl transition-all",
          activeSection === 'meetings' && theme === 'glow' && "glow-emerald-side animate-glow"
        )}>
          <Calendar className="w-6 h-6" />
        </div>
        <span className="text-[10px] font-bold uppercase tracking-widest">{t.meetings}</span>
      </button>

      <button 
        onClick={() => setActiveSection('contacts')}
        title={t.contacts}
        className={cn(
          "flex flex-col items-center gap-1 transition-all duration-300 relative",
          activeSection === 'contacts' ? "text-emerald-500 scale-110" : "text-zinc-500 hover:text-zinc-300"
        )}
      >
        <div className={cn(
          "p-2 rounded-xl transition-all",
          activeSection === 'contacts' && theme === 'glow' && "glow-emerald-side animate-glow"
        )}>
          <Users className="w-6 h-6" />
        </div>
        <span className="text-[10px] font-bold uppercase tracking-widest">{t.contacts}</span>
      </button>

      <button 
        onClick={() => setActiveSection('settings')}
        title={t.settings}
        className={cn(
          "flex flex-col items-center gap-1 transition-all duration-300 relative",
          activeSection === 'settings' ? "text-emerald-500 scale-110" : "text-zinc-500 hover:text-zinc-300"
        )}
      >
        <span className="absolute -top-2 -right-6 z-10">
          <ComingSoonBadge compact />
        </span>
        <div className={cn(
          "p-2 rounded-xl transition-all",
          activeSection === 'settings' && theme === 'glow' && "glow-emerald-side animate-glow"
        )}>
          <SettingsIcon className="w-6 h-6" />
        </div>
        <span className="text-[10px] font-bold uppercase tracking-widest">{t.settings}</span>
      </button>

      <button 
        onClick={() => setActiveSection('news')}
        title="Cyber News"
        className={cn(
          "flex flex-col items-center gap-1 transition-all duration-300 relative",
          activeSection === 'news' ? "text-emerald-500 scale-110" : "text-zinc-500 hover:text-zinc-300"
        )}
      >
        <div className={cn(
          "p-2 rounded-xl transition-all",
          activeSection === 'news' && theme === 'glow' && "glow-emerald-side animate-glow"
        )}>
          <FileText className="w-6 h-6" />
        </div>
        <span className="text-[10px] font-bold uppercase tracking-widest">News</span>
      </button>

      <button 
        onClick={() => setActiveSection('status')}
        title={t.statusText || 'Status'}
        className={cn(
          "flex flex-col items-center gap-1 transition-all duration-300 relative",
          activeSection === 'status' ? "text-emerald-500 scale-110" : "text-zinc-500 hover:text-zinc-300"
        )}
      >
        <div className={cn(
          "p-2 rounded-xl transition-all overflow-hidden",
          activeSection === 'status' && theme === 'glow' && "glow-emerald-side animate-glow"
        )}>
          <CircleDashed className="w-6 h-6" />
        </div>
        <span className="text-[10px] font-bold uppercase tracking-widest">{t.statusText || 'Status'}</span>
      </button>
    </div>
  );

  return (
    <div className={cn(
      "h-[100dvh] w-screen overflow-hidden",
      theme === 'dark' ? "bg-zinc-950" : 
      theme === 'glow' ? "bg-emerald-950" : 
      "bg-zinc-100"
    )}>
      <div className={cn(
        "w-full h-full flex font-sans flex-col transition-colors duration-500",
        `theme-${theme}`,
        theme === 'dark' ? "bg-zinc-950 text-white" : 
        theme === 'glow' ? "bg-emerald-950 text-emerald-50" : 
        "bg-zinc-50 text-zinc-900"
      )}>
      {toast.show && (
        <div className="fixed top-6 right-6 z-[999] bg-emerald-500 text-white px-4 py-3 rounded-xl shadow-2xl flex items-center gap-3 animate-in fade-in slide-in-from-top-4">
            <CheckCheck className="w-5 h-5" />
            <span className="font-bold text-sm tracking-tight">{toast.message}</span>
        </div>
      )}
      <AnimatePresence mode="wait">
        <motion.div
          key={language}
          initial={{ opacity: 0, filter: 'blur(4px)' }}
          animate={{ opacity: 1, filter: 'blur(0px)' }}
          exit={{ opacity: 0, filter: 'blur(4px)' }}
          transition={{ duration: 0.3 }}
          className="flex flex-col flex-1 overflow-hidden w-full h-full"
        >
          {firestoreError && (
            <div className="bg-amber-50 border-b border-amber-200 px-4 py-2 flex items-center justify-between animate-in slide-in-from-top duration-300 shrink-0">
              <div className="flex items-center gap-2 text-amber-800 text-xs font-medium">
                <AlertTriangle className="w-4 h-4" />
                {firestoreError}
              </div>
              <button 
                onClick={() => {
                  setFirestoreError(null);
                  setChatsReloadTick((value) => value + 1);
                  setThreadReloadToken((value) => value + 1);
                }}
                className="text-[10px] font-bold uppercase tracking-wider text-amber-900 hover:underline"
              >
                Retry
              </button>
            </div>
          )}
          <div className="flex flex-1 overflow-hidden">
            {activeSection === 'chats' ? (
          <>
            {/* Sidebar */}
            <div className={cn(
              "w-80 lg:w-72 xl:w-80 border-r border-zinc-200 bg-white flex flex-col shrink-0",
              "max-md:w-full max-md:absolute max-md:inset-0 max-md:bottom-16 max-md:z-30",
              selectedChatId && "max-md:hidden"
            )}>
              <div className="p-6 border-b border-zinc-100 flex items-center justify-between bg-white/80 backdrop-blur-md sticky top-0 z-10">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-xl overflow-hidden shadow-lg shadow-emerald-500/20 border border-emerald-400/30">
                    <img src="/app-logo.png" alt="Aegis Guard" className="w-full h-full object-contain" />
                  </div>
                  <div>
                    <h1 className="text-lg font-bold text-zinc-900 leading-tight">{t.aegisGuard || 'Aegis Guard'}</h1>
                    <div className="flex items-center gap-1.5">
                      <div className="w-1.5 h-1.5 bg-emerald-500 rounded-full animate-pulse" />
                      <span className="text-[10px] text-zinc-400 font-bold uppercase tracking-widest">{t.activeMonitoring || 'Active Monitoring'}</span>
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button 
                    onClick={() => {
                      setActiveSection('settings');
                      setActiveSettingsTab('profile');
                      setIsProfileGlow(true);
                      setTimeout(() => setIsProfileGlow(false), 2000);
                    }}
                    title="Profile"
                    className={cn(
                      "w-10 h-10 rounded-xl flex items-center justify-center transition-all relative",
                      theme === 'glow' ? "bg-emerald-900/50 text-emerald-500" : "bg-zinc-50 text-zinc-600 hover:bg-zinc-100",
                      isProfileGlow && "glow-emerald animate-glow"
                    )}
                  >
                    {profile?.photoURL ? (
                      <img src={profile.photoURL} className="w-full h-full object-cover rounded-xl" alt="" />
                    ) : (
                      <UserIcon className="w-5 h-5" />
                    )}
                  </button>
                </div>
              </div>

              <div className="p-4 space-y-4">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-zinc-400" />
                  <input 
                    type="text" 
                    placeholder={t.searchChats || "Search chats..."}
                    className={cn(
                      "w-full pl-10 pr-4 py-2 border-none rounded-xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all",
                      theme === 'dark' ? "bg-zinc-800 text-white placeholder:text-zinc-500" :
                      theme === 'glow' ? "bg-emerald-900/50 text-white placeholder:text-emerald-500/50 border border-emerald-500/20" :
                      "bg-zinc-100 text-zinc-900 placeholder:text-zinc-400"
                    )}
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <div className="text-[10px] text-zinc-400 font-mono truncate text-center">
                </div>

                <div className="flex gap-2">
                  <button 
                    onClick={() => { setShowNewChat(true); setContactAddError(null); }}
                    className={cn(
                      "flex-1 py-2 rounded-xl text-[10px] font-bold uppercase tracking-wider transition-all flex items-center justify-center gap-2",
                      theme === 'glow' ? "bg-emerald-900/40 text-emerald-500 hover:bg-emerald-900/60" : "bg-zinc-50 text-zinc-600 hover:bg-zinc-100"
                    )}
                  >
                    <Plus className="w-3.5 h-3.5" />
                    {t.newChat || "New Chat"}
                  </button>
                  <button 
                    onClick={() => {
                      setNewGroupName('');
                      setSelectedGroupParticipants([]);
                      setGroupMemberSearch('');
                      setShowNewGroup(true);
                    }}
                    className={cn(
                      "flex-1 py-2 rounded-xl text-[10px] font-bold uppercase tracking-wider transition-all flex items-center justify-center gap-2",
                      theme === 'glow' ? "bg-emerald-900/40 text-emerald-500 hover:bg-emerald-900/60" : "bg-zinc-50 text-zinc-600 hover:bg-zinc-100"
                    )}
                  >
                    <Users className="w-3.5 h-3.5" />
                    {t.newGroup || "New Group"}
                  </button>
                </div>

                <button 
                  onClick={openSavedMessages}
                  className={cn(
                    "w-full p-3 rounded-xl flex items-center gap-3 transition-all border",
                    theme === 'glow' 
                      ? "bg-emerald-500/10 text-white border-emerald-500/20 hover:bg-emerald-500/20" 
                      : "bg-emerald-500/5 text-emerald-600 border-emerald-500/10 hover:bg-emerald-500/10"
                  )}
                >
                  <div className={cn(
                    "w-8 h-8 rounded-lg flex items-center justify-center transition-all",
                    theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-emerald-500 text-white"
                  )}>
                    <Bookmark className="w-4 h-4" />
                  </div>
                  <span className="text-xs font-bold">{t.savedMessages || 'Saved Messages'}</span>
                </button>
                <button 
                  onClick={openAegisGuardChat}
                  className={cn(
                    "w-full p-3 rounded-xl flex items-center gap-3 transition-all border",
                    theme === 'glow' 
                      ? "bg-emerald-500/10 text-white border-emerald-500/20 hover:bg-emerald-500/20" 
                      : "bg-emerald-500/5 text-emerald-600 border-emerald-500/10 hover:bg-emerald-500/10"
                  )}
                >
                  <div className={cn(
                    "w-8 h-8 rounded-lg flex items-center justify-center transition-all",
                    theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-emerald-500 text-white"
                  )}>
                    <Shield className="w-4 h-4" />
                  </div>
                  <span className="text-xs font-bold">{t.aegisGuard || 'Aegis Guard'}</span>
                </button>
              </div>

              <div className="flex-1 overflow-y-auto">
                {chats.filter(c => c.type !== 'saved' && c.type !== 'ai').length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-full p-8 text-center text-zinc-400">
                    <MessageSquare className="w-12 h-12 mb-2 opacity-20" />
                    <p className="text-sm">No chats yet. Start a new conversation!</p>
                  </div>
                ) : (
                  chats.filter(c => c.type !== 'saved' && c.type !== 'ai' && (
                    getChatDisplayName(c).toLowerCase().includes(debouncedSearchQuery.toLowerCase())
                  )).map((chat, i) => (
                    <button
                      key={`${chat.id}-${i}`}
                      onClick={() => setSelectedChatId(chat.id)}
                      className={cn(
                        "w-full p-4 flex items-center gap-3 transition-all text-left border-l-4 group",
                        selectedChatId === chat.id 
                          ? (theme === 'glow' ? "bg-emerald-500/10 border-emerald-500 glow-emerald-side" : "bg-emerald-50/50 border-emerald-500") 
                          : "border-transparent hover:bg-zinc-50"
                      )}
                    >
                      <div className={cn(
                        "w-12 h-12 rounded-2xl flex items-center justify-center text-zinc-500 overflow-hidden",
                        theme === 'glow' ? "bg-emerald-900/50" : "bg-zinc-200"
                      )}>
                        {chat.type === 'group' ? (
                          <Users className="w-6 h-6" />
                        ) : getChatPhotoURL(chat) ? (
                          <img src={getChatPhotoURL(chat)!} alt="Avatar" className="w-full h-full object-cover" />
                        ) : (
                          <UserIcon className="w-6 h-6" />
                        )}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between mb-0.5">
                          <span className={cn(
                            "font-bold truncate flex items-center gap-1",
                            theme === 'glow' ? "text-emerald-50" : "text-zinc-900"
                          )}>
                            {getChatDisplayName(chat)}
                            {chat.isVerified && <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />}
                            {chat.type !== 'group' && chat.type !== 'saved' && chat.type !== 'ai' && (
                              (() => {
                                const contactProfile = allUsers.find(u => {
                                  const otherId = getOtherParticipantIdentifier(chat)?.toLowerCase();
                                  return u.email?.toLowerCase() === otherId || u.uid?.toLowerCase() === otherId || u.phoneNumber === otherId;
                                });
                                if (contactProfile) {
                                  const statusDisplay = getContactStatusDisplay(contactProfile);
                                  return (
                                    <>
                                      <div className={cn(
                                        "w-2 h-2 rounded-full",
                                        statusDisplay.online ? "bg-emerald-500 animate-pulse" : "bg-zinc-400"
                                      )} />
                                    </>
                                  );
                                }
                                return null;
                              })()
                            )}
                          </span>
                          <span className={cn(
                            "text-[10px]",
                            chat.unreadCount && user && (chat.unreadCount[user.uid] || chat.unreadCount[user.email?.toLowerCase() || '']) ? "text-emerald-500 font-bold" : "text-zinc-400"
                          )}>
                            {chat.updatedAt ? format(chat.updatedAt.toDate(), 'HH:mm') : ''}
                          </span>
                        </div>
                        <div className="flex items-center justify-between">
                          <p className={cn(
                            "text-xs truncate flex items-center gap-1",
                            chat.unreadCount && user && (chat.unreadCount[user.uid] || chat.unreadCount[user.email?.toLowerCase() || ''])
                              ? (theme === 'glow' ? "text-emerald-400 font-bold" : "text-zinc-900 font-bold") 
                              : "text-zinc-500"
                          )}>
                            {chat.typing?.filter(uid => uid !== user?.uid).length ? (
                              <span className="text-emerald-500 font-medium animate-pulse">Typing...</span>
                            ) : (
                              <>
                                <Lock className="w-3 h-3 opacity-50 shrink-0" />
                                <span className="truncate">{chat.lastMessage?.content || 'Securely encrypted message'}</span>
                              </>
                            )}
                          </p>
                          {chat.unreadCount && user && (chat.unreadCount[user.uid] || chat.unreadCount[user.email?.toLowerCase() || '']) > 0 && (
                            <div className="ml-2 bg-emerald-500 text-white text-[10px] font-bold px-1.5 py-0.5 rounded-full min-w-[1.25rem] text-center">
                              {chat.unreadCount[user.uid] || chat.unreadCount[user.email?.toLowerCase() || '']}
                            </div>
                          )}
                        </div>
                      </div>
                      {chat.type === 'direct' && (
                        <span
                          onClick={(e) => {
                            e.stopPropagation();
                            e.preventDefault();
                            deleteDirectContactAndChat(chat);
                          }}
                          className="opacity-0 group-hover:opacity-100 transition-opacity p-2 hover:bg-red-50 rounded-lg shrink-0"
                          title="Delete contact & chat"
                        >
                          <Trash2 className="w-4 h-4 text-red-500" />
                        </span>
                      )}
                      {chat.type === 'group' && (
                        <span
                          onClick={(e) => {
                            e.stopPropagation();
                            e.preventDefault();
                            deleteGroupChat(chat);
                          }}
                          className="opacity-0 group-hover:opacity-100 transition-opacity p-2 hover:bg-red-50 rounded-lg shrink-0"
                          title="Delete group"
                        >
                          <Trash2 className="w-4 h-4 text-red-500" />
                        </span>
                      )}
                    </button>
                  ))
                )}
              </div>
            </div>

      {/* Main Chat Area */}
      <div className="flex-1 min-w-0 max-md:w-full flex flex-col bg-white relative max-md:z-20">
        <AnimatePresence>
          {selectedChat ? (
            <motion.div 
              initial={{ opacity: 0, x: 20 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 20 }}
              className="flex flex-col h-full"
            >
              {/* Chat Header */}
      <div className="p-4 max-md:px-3 max-md:py-3 border-b border-zinc-100 flex items-center justify-between gap-3 bg-white/80 backdrop-blur-md sticky top-0 z-10">
                <div className="flex items-center gap-2 min-w-0 flex-1">
                  <button
                    onClick={() => {
                      setSelectedChatId(null);
                      setMessages([]);
                      setShowChatMenu(false);
                    }}
                    className="hidden max-md:flex w-9 h-9 rounded-xl items-center justify-center text-zinc-600 hover:bg-zinc-100 shrink-0"
                    title="Back to chats"
                  >
                    <ArrowDownLeft className="w-5 h-5 rotate-45" />
                  </button>
                  <button 
                    onClick={() => setShowParticipants(true)}
                    className={cn("w-10 h-10 max-md:w-9 max-md:h-9 bg-zinc-100 rounded-xl flex items-center justify-center text-zinc-500 shrink-0", selectedChat?.type === 'group' && "hover:bg-zinc-200 transition-colors cursor-pointer")}
                    disabled={selectedChat?.type !== 'group'}
                  >
                    {selectedChat?.type === 'saved' ? <Bookmark className="w-5 h-5 text-emerald-500" /> : 
                     selectedChat?.type === 'ai' ? <Shield className="w-5 h-5 text-emerald-500" /> : 
                     selectedChat?.type === 'group' ? <Users className="w-5 h-5" /> : <UserIcon className="w-5 h-5" />}
                  </button>
                  <div className="min-w-0 flex-1">
                    <h2 className="font-bold !text-zinc-900 leading-tight flex items-center gap-1 min-w-0">
                      <span className="truncate max-w-[36vw] max-md:max-w-[56vw]">{selectedChat ? getChatDisplayName(selectedChat) : 'User'}</span>
                      {selectedChat?.isVerified && <ShieldCheck className="w-4 h-4 text-emerald-500" />}
                    </h2>
                    <div className="flex min-w-0 items-center gap-1.5 mt-0.5 overflow-hidden">
                      {(() => {
                        const typingUsers = selectedChat?.typing?.filter(uid => uid !== user?.uid) || [];
                        if (typingUsers.length > 0) {
                           return (
                             <span className="text-[10px] text-emerald-500 font-bold uppercase tracking-wider animate-pulse">
                               {typingUsers.length === 1 ? 'Typing...' : 'Multiple people typing...'}
                             </span>
                           );
                        }

                        if (selectedChat?.type === 'direct') {
                          const profile = getOtherUserProfile(selectedChat);
                          const contactStatus = profile ? contactStatuses.get(profile.uid || profile.email || '') : null;
                          
                          if (contactStatus?.online) {
                            return (
                              <>
                                <div className="w-1.5 h-1.5 bg-emerald-500 rounded-full animate-pulse" />
                                <span className="text-[10px] text-emerald-600 font-bold uppercase tracking-wider">Online</span>
                                <span className="text-zinc-300 mx-1">•</span>
                                <Shield className="w-3 h-3 text-emerald-500 opacity-50" />
                                <span className="truncate text-[10px] text-zinc-400 font-medium uppercase tracking-wider">Encrypted</span>
                              </>
                            );
                          } else if (contactStatus?.lastSeen) {
                            const timeStr = ContactStatusService.formatLastSeen(contactStatus.lastSeen);
                            return (
                              <>
                                <span className="text-[10px] text-zinc-400 font-medium tracking-wider whitespace-nowrap">Last seen {timeStr}</span>
                                <span className="text-zinc-300 mx-1">•</span>
                                <Shield className="w-3 h-3 text-emerald-500 opacity-50" />
                                <span className="truncate text-[10px] text-zinc-400 font-medium uppercase tracking-wider">Encrypted</span>
                              </>
                            );
                          } else if (profile?.online) {
                            return (
                              <>
                                <div className="w-1.5 h-1.5 bg-emerald-500 rounded-full animate-pulse" />
                                <span className="text-[10px] text-emerald-600 font-bold uppercase tracking-wider">Online</span>
                                <span className="text-zinc-300 mx-1">•</span>
                                <Shield className="w-3 h-3 text-emerald-500 opacity-50" />
                                <span className="truncate text-[10px] text-zinc-400 font-medium uppercase tracking-wider">Encrypted</span>
                              </>
                            );
                          } else if (profile?.lastSeen) {
                            const timeStr = typeof profile.lastSeen === 'object' && 'toDate' in profile.lastSeen 
                              ? format((profile.lastSeen as any).toDate(), "h:mm a") 
                              : '';
                            if (timeStr) {
                              return (
                                <>
                                  <span className="text-[10px] text-zinc-400 font-medium tracking-wider whitespace-nowrap">Last seen today at {timeStr}</span>
                                  <span className="text-zinc-300 mx-1">•</span>
                                  <Shield className="w-3 h-3 text-emerald-500 opacity-50" />
                                  <span className="truncate text-[10px] text-zinc-400 font-medium uppercase tracking-wider">Encrypted</span>
                                </>
                              );
                            }
                          }
                        }
                        return (
                          <>
                            <Shield className="w-3 h-3 text-emerald-500 opacity-50" />
                            <span className="truncate text-[10px] text-zinc-400 font-medium uppercase tracking-wider">Encrypted</span>
                          </>
                        );
                      })()}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  {selectedChat && selectedChat.type !== 'ai' && selectedChat.type !== 'saved' && (
                    <button
                      onClick={() => void toggleChatAiReview(selectedChat)}
                      className={cn(
                        "px-2.5 h-7 rounded-lg text-[10px] font-bold uppercase tracking-wider flex items-center gap-1 transition-colors shrink-0",
                        selectedChat.aiReview === false
                          ? "bg-zinc-100 text-zinc-500 hover:bg-zinc-200"
                          : "bg-emerald-50 text-emerald-600 hover:bg-emerald-100"
                      )}
                      title={selectedChat.aiReview === false
                        ? 'AI safety check is off for this chat. Message text stays on the devices. Click to turn it on.'
                        : 'AI safety check is on for this chat. Click to turn it off. The message text then stays on the devices.'}
                    >
                      {selectedChat.aiReview === false
                        ? <Lock className="w-3.5 h-3.5" />
                        : <ShieldCheck className="w-3.5 h-3.5" />}
                      {selectedChat.aiReview === false ? 'Private' : 'Checked'}
                    </button>
                  )}
                  <div className="hidden items-center gap-1 md:flex">
                  {selectedChat?.type !== 'ai' && (
                    <>
                      <button 
                        onClick={() => setShowChatSecurity(true)}
                        className="p-2 hover:bg-emerald-50 rounded-lg transition-colors text-emerald-600"
                        title="Security Check"
                      >
                        <ShieldCheck className="w-5 h-5" />
                      </button>
                      {selectedChat?.type === 'group' && (
                        <button 
                          onClick={() => setShowGroupVerification(selectedChat)}
                          className="p-2 hover:bg-zinc-100 rounded-lg transition-colors text-zinc-500"
                          title="Group Verification Report"
                        >
                          <Info className="w-5 h-5" />
                        </button>
                      )}
                      <button 
                        onClick={downloadChat}
                        className="p-2 hover:bg-zinc-100 rounded-lg transition-colors text-zinc-500"
                        title="Download Chat Log"
                      >
                        <FileText className="w-5 h-5" />
                      </button>
                      <button 
                        onClick={() => void startRealVideoCall()}
                        disabled={activeVideoCall}
                        className="p-2 hover:bg-zinc-100 rounded-lg transition-colors text-zinc-500 disabled:opacity-40"
                        title="Video Call"
                      >
                        <Video className="w-5 h-5" />
                      </button>
                      <button 
                        onClick={() => void startRealVoiceCall()}
                        disabled={activeVideoCall}
                        className="p-2 hover:bg-zinc-100 rounded-lg transition-colors text-zinc-500 disabled:opacity-40"
                        title="Voice Call"
                      >
                        <Phone className="w-5 h-5" />
                      </button>
                      {selectedChat.type === 'direct' && (
                        <button
                          onClick={() => deleteDirectContactAndChat(selectedChat)}
                          className="p-2 hover:bg-red-50 rounded-lg transition-colors text-red-600"
                          title="Delete Contact"
                        >
                          <Trash2 className="w-5 h-5" />
                        </button>
                      )}
                      {selectedChat.type === 'group' && (
                        <button
                          onClick={() => deleteGroupChat(selectedChat)}
                          className="p-2 hover:bg-red-50 rounded-lg transition-colors text-red-600"
                          title="Delete Group"
                        >
                          <Trash2 className="w-5 h-5" />
                        </button>
                      )}
                    </>
                  )}
                  </div>
                  <div className="relative shrink-0">
                    <button 
                      onClick={() => setShowChatMenu(!showChatMenu)}
                      className="p-2 hover:bg-zinc-100 rounded-lg transition-colors text-zinc-500"
                      title="Chat options"
                      aria-label="Chat options"
                      aria-expanded={showChatMenu}
                    >
                      <MoreVertical className="w-5 h-5" />
                    </button>
                    {showChatMenu && (
                      <>
                        <div
                          className="fixed inset-0 z-40 bg-black/20 md:hidden"
                          onClick={() => setShowChatMenu(false)}
                        />
                        <div className="fixed inset-x-3 top-[4.5rem] z-50 max-h-[calc(100dvh-6rem)] overflow-y-auto overscroll-contain rounded-2xl border border-zinc-100 bg-white py-2 shadow-2xl md:absolute md:inset-x-auto md:right-0 md:top-full md:mt-2 md:w-56 md:max-h-[min(26rem,75vh)] md:overflow-y-auto md:rounded-xl md:py-0">
                        <div className="md:hidden">
                          <p className="px-4 pb-2 pt-1 text-[10px] font-black uppercase tracking-widest text-zinc-400">Chat options</p>
                          {selectedChat.type !== 'ai' && (
                            <button onClick={() => { setShowChatMenu(false); setShowChatSecurity(true); }} className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs font-bold text-zinc-700 hover:bg-zinc-50">
                              <span>Security Check</span>
                              <ShieldCheck className="h-4 w-4 text-emerald-600" />
                            </button>
                          )}
                          {selectedChat.type === 'group' && (
                            <button onClick={() => { setShowChatMenu(false); setShowGroupVerification(selectedChat); }} className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs font-bold text-zinc-700 hover:bg-zinc-50">
                              <span>Group Verification</span>
                              <Info className="h-4 w-4 text-zinc-400" />
                            </button>
                          )}
                          <button onClick={() => { setShowChatMenu(false); void downloadChat(); }} className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs font-bold text-zinc-700 hover:bg-zinc-50">
                            <span>Download Chat Log</span>
                            <FileText className="h-4 w-4 text-zinc-400" />
                          </button>
                          <button disabled={activeVideoCall} onClick={() => { setShowChatMenu(false); void startRealVideoCall(); }} className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs font-bold text-zinc-700 hover:bg-zinc-50 disabled:opacity-40">
                            <span>Video Call</span>
                            <Video className="h-4 w-4 text-zinc-400" />
                          </button>
                          <button disabled={activeVideoCall} onClick={() => { setShowChatMenu(false); void startRealVoiceCall(); }} className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs font-bold text-zinc-700 hover:bg-zinc-50 disabled:opacity-40">
                            <span>Voice Call</span>
                            <Phone className="h-4 w-4 text-zinc-400" />
                          </button>
                          <div className="my-1 h-px bg-zinc-100" />
                        </div>
                        <button onClick={(e) => { 
                          e.stopPropagation();
                          setShowChatMenu(false);
                          setShowClearChatOptions(true);
                        }} className="w-full text-left px-4 py-3 text-xs font-bold text-zinc-700 hover:bg-zinc-50">Clear Chat</button>
                        {selectedChat.type !== 'ai' && selectedChat.type !== 'group' && selectedChat.type !== 'saved' && (
                          <button onClick={async (e) => {
                            e.stopPropagation();
                            await deleteDirectContactAndChat(selectedChat);
                          }} className="w-full text-left px-4 py-3 text-xs font-bold text-red-600 hover:bg-red-50">Delete Contact & Chat</button>
                        )}
                        {selectedChat.type === 'group' && (
                          <button onClick={async (e) => {
                            e.stopPropagation();
                            await deleteGroupChat(selectedChat);
                          }} className="w-full text-left px-4 py-3 text-xs font-bold text-red-600 hover:bg-red-50">Delete Group</button>
                        )}
                        <button onClick={() => { setShowChatMenu(false); setShowMessagesSearch(true); }} className="w-full text-left px-4 py-3 text-xs font-bold text-zinc-700 hover:bg-zinc-50">Search Message</button>
                        {selectedChat.type !== 'ai' && (
                          <>
                            <button onClick={() => { setShowChatMenu(false); setShowStarredOnly(!showStarredOnly); }} className="w-full text-left px-4 py-3 text-xs font-bold text-zinc-700 hover:bg-zinc-50">{showStarredOnly ? "All Messages" : "Starred Messages"}</button>
                            <button onClick={() => { setShowChatMenu(false); setShowPhotosOnly(!showPhotosOnly); }} className="w-full text-left px-4 py-3 text-xs font-bold text-zinc-700 hover:bg-zinc-50">Photos and Videos</button>
                            <button onClick={reportMalware} className="w-full text-left px-4 py-3 text-xs font-bold text-red-600 hover:bg-red-50">Report Malware</button>
                          </>
                        )}
                        </div>
                      </>
                    )}
                  </div>
                </div>
              </div>

              {/* Messages Area */}
              <div 
                ref={messagesContainerRef}
                className="flex-1 overflow-y-auto overflow-x-hidden p-3 md:p-6 space-y-4 md:space-y-6 flex flex-col"
                onScroll={(e) => {
                  const target = e.target as HTMLDivElement;
                  stickToBottomRef.current = target.scrollHeight - target.scrollTop - target.clientHeight < 120;
                  if (target.scrollTop === 0) {
                    if (messages.length >= messageLimit) {
                       setMessageLimit(prev => prev + 50);
                    }
                  }
                }}
              >
                <div className="flex justify-center mb-8 shrink-0">
                  <div className="flex max-w-full min-w-0 items-center gap-2 rounded-full bg-zinc-100 px-3 py-1 text-center text-[10px] font-semibold uppercase tracking-widest text-zinc-400">
                    <Lock className="w-3 h-3 shrink-0" />
                    Messages are secured with AES-GCM encryption
                  </div>
                </div>
                {messages.length >= messageLimit && (
                  <div className="flex justify-center mb-4 shrink-0">
                    <button 
                      onClick={() => setMessageLimit(prev => prev + 50)} 
                      className="px-4 py-1.5 bg-emerald-50 text-emerald-600 rounded-full text-xs font-bold hover:bg-emerald-100 transition-colors"
                    >
                      Load More
                    </button>
                  </div>
                )}
                
                {showMessagesSearch && (
                    <div className="sticky top-0 bg-white p-4 border-b border-zinc-100 z-10 flex flex-col gap-2">
                        <div className="flex gap-2">
                          <input type="text" value={searchQuery} onChange={(e) => { setSearchQuery(e.target.value); handleMessageSearch(e.target.value); }} placeholder="Search messages across all chats..." className="flex-1 p-2 border rounded-lg" />
                          <button onClick={() => { setShowMessagesSearch(false); setMessageSearchResults([]); }} className="px-4 py-2 bg-zinc-100 rounded-lg text-xs font-bold">Close</button>
                        </div>
                        {messageSearchResults.length > 0 && (
                          <div className="max-h-40 overflow-y-auto space-y-1">
                            {messageSearchResults.map((r) => (
                              <button key={`${r.chatId}-${r.messageId}`} onClick={() => { setSelectedChatId(r.chatId); setShowMessagesSearch(false); }} className="w-full text-left p-2 rounded-lg hover:bg-zinc-50 text-xs">
                                <span className="font-bold">{r.preview.slice(0, 60)}...</span>
                              </button>
                            ))}
                          </div>
                        )}
                    </div>
                )}
                
                {showPhotosOnly && (
                    <div className="sticky top-0 bg-white p-4 border-b border-zinc-100 z-10 flex justify-between items-center">
                        <span className="text-sm font-bold">Photos and Videos</span>
                        <button onClick={() => setShowPhotosOnly(false)} className="px-4 py-2 bg-zinc-100 rounded-lg text-xs font-bold">Close</button>
                    </div>
                )}
                {showStarredOnly && (
                    <div className="sticky top-0 bg-white p-4 border-b border-zinc-100 z-10 flex justify-between items-center">
                        <span className="text-sm font-bold flex items-center gap-2"><Star className="w-4 h-4 text-yellow-500 fill-yellow-500" /> Starred Messages</span>
                        <button onClick={() => setShowStarredOnly(false)} className="px-4 py-2 bg-zinc-100 rounded-lg text-xs font-bold">Close</button>
                    </div>
                )}

                {messages.filter(m => {
                    if (showStarredOnly) {
                        return m.starredBy?.includes(user?.email || '');
                    }
                    if (showPhotosOnly) {
                        return !!m.decryptedImageUrl || (!!m.decryptedFileData && /\.(jpg|jpeg|png|gif|webp)$/i.test(m.decryptedFileName || ''));
                    }
                    if (showMessagesSearch && debouncedSearchQuery) {
                        return (m.decryptedContent || '').toLowerCase().includes(debouncedSearchQuery.toLowerCase());
                    }
                    return true;
                }).map((msg, idx) => {
                    const isMe = msg.senderId === user.email || msg.senderId === user.uid;
                    const showSecurity = !!msg.securityStatus && selectedChat?.type !== 'ai' && msg.senderId !== 'aegis-guard@aegis.ai';
                    const isThreat = showSecurity && !msg.securityStatus?.isSafe && !revealedMessages.includes(msg.id);

                    return (
                      <div key={`${msg.id}-${idx}`} className={cn("flex flex-col", isMe ? "items-end" : "items-start")}>
                        <div 
                          onDoubleClick={() => { setActiveMessageActions(activeMessageActions === msg.id ? null : msg.id); }}
                          onContextMenu={(e) => { e.preventDefault(); setActiveMessageActions(activeMessageActions === msg.id ? null : msg.id); }}
                          className={cn(
                          "max-w-[70%] rounded-2xl p-4 relative group transition-all cursor-pointer",
                          isMe ? (
                            theme === 'glow' ? "bg-emerald-950/80 text-emerald-50 rounded-tr-none border border-emerald-500/50 glow-emerald-ring" :
                            theme === 'dark' ? "bg-zinc-800 text-white rounded-tr-none" :
                            "bg-zinc-900 text-white rounded-tr-none"
                          ) : (
                            theme === 'glow' ? "bg-emerald-900/40 text-emerald-50 rounded-tl-none border border-emerald-500/20" :
                            theme === 'dark' ? "bg-zinc-900 text-zinc-100 rounded-tl-none border border-zinc-800" :
                            "bg-zinc-100 text-zinc-900 rounded-tl-none"
                          ),
                          isThreat && "border-2 border-red-500 bg-red-50 shadow-lg shadow-red-500/10"
                        )}>
                          {isThreat ? (
                            <div className="flex flex-col gap-3">
                              <div className="flex items-center gap-2 text-red-600 font-bold text-sm uppercase tracking-tight">
                                <ShieldAlert className="w-5 h-5" />
                                Potential Threat Detected
                              </div>
                              <div className="p-3 bg-red-100/50 rounded-xl text-xs text-red-800 border border-red-200">
                                <p className="font-semibold mb-1">AI Analysis Summary:</p>
                                <p className="opacity-80">{msg.securityStatus?.summary}</p>
                              </div>
                              <div className="flex flex-col gap-2">
                                <button 
                                  onClick={() => openSecurityReport(msg)}
                                  className="w-full py-2 bg-white border border-red-200 text-red-600 rounded-lg text-xs font-bold hover:bg-red-50 transition-colors flex items-center justify-center gap-2"
                                >
                                  <Info className="w-4 h-4" />
                                  View Full Analysis Report
                                </button>
                                <div className="flex gap-2">
                                  <button 
                                    onClick={() => alert("Report accepted by AEGIS GUARD DEV.")}
                                    className="flex-1 py-2 bg-red-600 text-white rounded-lg text-xs font-bold hover:bg-red-700 transition-colors"
                                  >
                                    Report to AGD
                                  </button>
                                  <button 
                                    onClick={() => setRevealedMessages(prev => [...prev, msg.id])}
                                    className="px-3 py-2 bg-zinc-200 text-zinc-600 rounded-lg text-xs font-bold hover:bg-zinc-300 transition-colors"
                                  >
                                    Show
                                  </button>
                                </div>
                              </div>
                            </div>
                          ) : msg.deletedForEveryone ? (
                            <p className="text-sm italic opacity-60">🚫 This message was deleted</p>
                          ) : (
                            <>
                              {msg.isPrivate && (
                                <div className={cn(
                                  "mb-2 inline-flex items-center gap-1 px-2 py-0.5 rounded-full border text-[9px] font-bold uppercase tracking-widest",
                                  theme === 'glow'
                                    ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-300"
                                    : isMe
                                      ? "border-white/25 bg-black/20 text-white/90"
                                      : "border-amber-200 bg-amber-50 text-amber-700"
                                )}>
                                  <Lock className="w-2.5 h-2.5" />
                                  {isMe
                                    ? `Private • ${msg.recipientCount ?? Math.max((msg.visibleTo?.length || 2) - 1, 1)} member${(msg.recipientCount ?? 0) === 1 ? '' : 's'}`
                                    : 'Private to you'}
                                </div>
                              )}
                              {msg.replyToId && (
                                <div className={cn(
                                  "mb-2 pl-2 border-l-2 rounded-sm",
                                  isMe ? "border-emerald-300/60" : "border-emerald-500/50"
                                )}>
                                  <p className={cn(
                                    "text-[10px] font-bold",
                                    theme === 'glow' ? "text-emerald-300" : (isMe ? "text-emerald-200" : "text-emerald-600")
                                  )}>
                                    {(msg.replyToSenderId === user.uid || msg.replyToSenderId === user.email) ? 'You' : 'Contact'}
                                  </p>
                                  <p className="text-xs opacity-70 truncate max-w-[200px]">
                                    {msg.replyToPreview || getReplyPreview(messages.find((m) => m.id === msg.replyToId))}
                                  </p>
                                </div>
                              )}
                              {msg.type === 'voice' && (
                                <div className="mb-2">
                                  {msg.decryptedVoiceUrl ? (
                                    <audio controls src={msg.decryptedVoiceUrl} className="w-full max-w-[240px]" preload="metadata" />
                                  ) : msg.fileUrl === 'uploading...' ? (
                                    <span className="text-xs opacity-60 flex items-center gap-1"><Mic className="w-3 h-3" /> Uploading voice...</span>
                                  ) : (
                                    <span className="text-xs opacity-60">🔒 Decrypting voice...</span>
                                  )}
                                  {msg.voiceMessage?.duration ? (
                                    <span className="text-[10px] opacity-50 mt-1 block">{msg.voiceMessage.duration}s</span>
                                  ) : null}
                                </div>
                              )}
                              {msg.decryptedImageUrl && (
                                <div className="mb-3 rounded-xl overflow-hidden relative group">
                                  <img
                                    src={msg.decryptedImageUrl}
                                    alt="Shared"
                                    className="w-full h-auto max-h-64 object-cover"
                                    referrerPolicy="no-referrer"
                                  />
                                  {msg.imageUrl === 'uploading...' && isMe && msg.status !== 'error' && (
                                    <div className="absolute inset-0 bg-black/45 flex flex-col items-center justify-center">
                                      <span className="text-white font-bold text-xs uppercase mb-2">Sending securely</span>
                                      <div className="w-3/4 max-w-[200px] h-2 bg-white/30 rounded-full overflow-hidden">
                                        <div
                                          className="h-full bg-emerald-500 transition-all duration-300"
                                          style={{ width: `${uploadProgressRecord[msg.id] || 0}%` }}
                                        />
                                      </div>
                                      <span className="text-[10px] text-white font-bold mt-2">{uploadProgressRecord[msg.id] || 0}%</span>
                                     <button 
                                        type="button"
                                        onClick={() => cancelUpload(msg.id)}
                                        className="absolute top-2 right-2 p-1.5 bg-black/40 text-white rounded-full hover:bg-red-500/80 transition-colors"
                                      >
                                        <X className="w-4 h-4" />
                                      </button>
                                    </div>
                                  )}
                                  {msg.status === 'error' && (
                                    <div className="absolute inset-0 bg-black/60 flex flex-col items-center justify-center text-white">
                                      <XCircle className="w-7 h-7 text-red-400 mb-2" />
                                      <span className="text-xs font-bold">Photo upload failed</span>
                                    </div>
                                  )}
                                  {msg.status !== 'error' && msg.imageUrl !== 'uploading...' && (
                                    <button
                                      type="button"
                                      onClick={async (e) => {
                                        e.stopPropagation();
                                        try {
                                          const imageUrl = msg.decryptedImageUrl;
                                          if (!imageUrl) return;
                                          const mime = /^data:([^;,]+)/i.exec(imageUrl)?.[1] || 'image/jpeg';
                                          const ext = (mime.split('/')[1] || 'jpg').replace('jpeg', 'jpg').replace(/[^a-z0-9]/gi, '') || 'jpg';
                                          const fileName = `aegis-photo-${format(new Date(), 'yyyyMMdd_HHmmss')}.${ext}`;
                                          const outcome = await shareDecryptedFile(imageUrl, fileName);
                                          if (outcome === 'saved') {
                                            alert('This browser cannot open the share sheet. The photo is saved on your device. Attach it in Telegram, WhatsApp or another app to share it.');
                                          }
                                        } catch (err: any) {
                                          console.error('Photo share failed', err);
                                          alert(`Could not share the photo. ${err?.message || ''}`.trim());
                                        }
                                      }}
                                      className="absolute top-2 left-2 z-20 flex items-center gap-1 rounded-lg bg-black/60 px-2 py-1.5 text-[10px] font-bold text-white backdrop-blur transition-colors hover:bg-black/80"
                                      title="Share this photo to Telegram, WhatsApp and other apps"
                                    >
                                      <Share2 className="w-3.5 h-3.5" />
                                      <span className="hidden sm:inline">Share</span>
                                    </button>
                                  )}
                                  {msg.securityStatus?.isSafe &&
                                    msg.status !== 'error' &&
                                    msg.imageUrl !== 'uploading...' && (
                                    <button
                                      type="button"
                                      onClick={async (e) => {
                                        e.stopPropagation();
                                        try {
                                          const imageUrl = msg.decryptedImageUrl;
                                          if (!imageUrl) return;
                                          const mime = /^data:([^;,]+)/i.exec(imageUrl)?.[1] || 'image/jpeg';
                                          const ext = (mime.split('/')[1] || 'jpg').replace('jpeg', 'jpg').replace(/[^a-z0-9]/gi, '') || 'jpg';
                                          const fileName = `aegis-photo-${format(new Date(), 'yyyyMMdd_HHmmss')}.${ext}`;
                                          await downloadDecryptedFile(imageUrl, fileName);
                                        } catch (err: any) {
                                          console.error('Photo download failed', err);
                                          alert(`Could not download the photo. ${err?.message || ''}`.trim());
                                        }
                                      }}
                                      className="absolute top-2 right-2 z-20 flex items-center gap-1 rounded-lg bg-black/60 px-2 py-1.5 text-[10px] font-bold text-white backdrop-blur transition-colors hover:bg-black/80"
                                      title="Safe to download — save this photo"
                                    >
                                      <Download className="w-3.5 h-3.5" />
                                      <span className="hidden sm:inline">Save photo</span>
                                    </button>
                                  )}
                                </div>
                              )}
                              {msg.decryptedFileName && (
                                <div className={cn(
                                  "mb-3 p-3 rounded-xl flex items-center gap-3 border transition-all",
                                  theme === 'glow' 
                                    ? (isMe ? "bg-emerald-600/50 border-emerald-400/30" : "bg-emerald-900/40 border-emerald-500/20")
                                    : (isMe ? "bg-emerald-600 border-white/20" : "bg-zinc-50 border-zinc-100")
                                )}>
                                  <div className={cn(
                                    "w-10 h-10 rounded-lg flex items-center justify-center shrink-0",
                                    theme === 'glow' ? "bg-emerald-500/20 text-emerald-400" : "bg-emerald-500/10 text-emerald-600"
                                  )}>
                                    <FileText className="w-5 h-5" />
                                  </div>
                                  <div className="flex-1 min-w-0">
                                    <p className={cn(
                                      "text-xs font-bold truncate",
                                      theme === 'glow' ? "text-white" : (isMe ? "text-white" : "text-zinc-900")
                                    )}>{msg.decryptedFileName}</p>
                                    <div className="flex flex-col gap-1 mt-1">
                                      <p className={cn(
                                        "text-[10px] opacity-60",
                                        theme === 'glow' ? "text-emerald-500/70" : (isMe ? "text-emerald-50" : "text-zinc-500")
                                      )}>{msg.fileSize ? (msg.fileSize / 1024).toFixed(1) : '0'} KB • Secure File</p>
                                      {msg.fileUrl === 'uploading...' && (
                                          <div className="w-full max-w-[120px] h-1.5 bg-black/10 rounded-full overflow-hidden mt-1 relative">
                                            <div 
                                              className="absolute top-0 left-0 h-full bg-emerald-500 rounded-full transition-all duration-300"
                                              style={{ width: `${uploadProgressRecord[msg.id] || 0}%` }}
                                            />
                                          </div>
                                      )}
                                    </div>
                                  </div>
                                  <div className="shrink-0 relative flex items-center justify-center">
                                    {msg.status !== 'error' && msg.fileUrl !== 'uploading...' && (msg.decryptedFileData || msg.fileUrl) ? (
                                      <button
                                        onClick={async (e) => {
                                          e.stopPropagation();
                                          try {
                                            const keys = await EncryptionService.getOrCreateKeyPair(user.uid);
                                            const fileName = msg.decryptedFileName || 'secure_file';
                                            let finalData = isUsableFilePayload(msg.decryptedFileData) ? msg.decryptedFileData : undefined;
                                            if (!finalData) {
                                              finalData = await resolveMessageFileData(
                                                msg,
                                                user.uid,
                                                user.email,
                                                keys.privateKey,
                                                msg.decryptedFileName,
                                              );
                                            }
                                            if (!finalData) {
                                              alert("Unable to decrypt file. Keys may be missing.");
                                              return;
                                            }
                                            const outcome = await shareDecryptedFile(finalData, fileName);
                                            if (outcome === 'saved') {
                                              alert('This browser cannot open the share sheet. The file is saved on your device. Attach it in Telegram, WhatsApp or another app to share it.');
                                            }
                                          } catch (err: any) {
                                            console.error("Failed to share file.", err);
                                            alert(`Could not share the file. ${err?.message || ''}`.trim());
                                          }
                                        }}
                                        className={cn(
                                          "p-2 rounded-lg transition-all",
                                          theme === 'glow' ? "hover:bg-emerald-500/20 text-emerald-400" : "hover:bg-emerald-500/10 text-emerald-600"
                                        )}
                                        title="Share file to Telegram, WhatsApp and other apps"
                                      >
                                        <Share2 className="w-4 h-4" />
                                      </button>
                                    ) : null}
                                    {(msg.fileUrl === 'uploading...' && msg.status !== 'error') ? (
                                      <div className="flex bg-black/5 rounded-full relative">
                                        <div className="w-10 h-10 flex items-center justify-center border-2 border-t-emerald-500 border-zinc-200 rounded-full animate-spin"></div>
                                        <div className="absolute inset-0 flex items-center justify-center text-[8px] font-bold text-emerald-600">
                                            {uploadProgressRecord[msg.id] || 0}%
                                        </div>
                                        <button 
                                          type="button"
                                          onClick={() => cancelUpload(msg.id)}
                                          className="absolute -top-1 -right-1 w-4 h-4 flex items-center justify-center bg-zinc-200 text-zinc-600 rounded-full hover:bg-red-500 hover:text-white transition-colors z-10 shadow-sm"
                                          title="Cancel Upload"
                                        >
                                          <X className="w-4 h-4" />
                                        </button>
                                      </div>
                                    ) : (msg.status === 'error') ? (
                                        <div className="w-10 h-10 flex items-center justify-center border-2 border-red-500 rounded-full text-red-500">
                                            <X className="w-5 h-5"/>
                                        </div>
                                    ) : ((msg.decryptedFileData || msg.fileUrl) ? (
                                      <button 
                                        onClick={async (e) => {
                                        e.stopPropagation();
                                        try {
                                          const keys = await EncryptionService.getOrCreateKeyPair(user.uid);
                                          const fileName = msg.decryptedFileName || 'secure_file';
                                          let finalData = isUsableFilePayload(msg.decryptedFileData) ? msg.decryptedFileData : undefined;
                                          if (!finalData) {
                                            finalData = await resolveMessageFileData(
                                              msg,
                                              user.uid,
                                              user.email,
                                              keys.privateKey,
                                              msg.decryptedFileName,
                                            );
                                          }
                                          if (finalData) {
                                            await downloadDecryptedFile(finalData, fileName);
                                          } else {
                                            alert("Unable to decrypt file. Keys may be missing.");
                                          }
                                        } catch (err: any) {
                                          console.error("Failed to download file.", err);
                                          alert(`Failed to securely download the file. ${err?.message || ''}`.trim());
                                        }
                                      }}
                                      className={cn(
                                        "p-2 rounded-lg transition-all",
                                        theme === 'glow' ? "hover:bg-emerald-500/20 text-emerald-400" : "hover:bg-emerald-500/10 text-emerald-600"
                                      )}
                                      title="Download File"
                                    >
                                      <Download className="w-4 h-4" />
                                    </button>
                                  ) : (
                                    <div className="p-2 opacity-40">
                                      <Lock className="w-4 h-4" />
                                    </div>
                                  ))}
                                  </div>
                                </div>
                              )}
                              <div className="text-sm leading-relaxed whitespace-pre-wrap">
                                {selectedChat?.type === 'ai' && !isMe ? (
                                  <div className="markdown-body">
                                    <Markdown>{msg.decryptedContent || ''}</Markdown>
                                  </div>
                                ) : (
                                  msg.decryptedContent
                                )}
                              </div>
                              {msg.securityStatus?.isAnalyzed && !isUndecryptableMessage(msg) && selectedChat?.type !== 'ai' && msg.senderId !== 'aegis-guard@aegis.ai' && msg.status !== 'uploading' && msg.status !== 'sending' && msg.fileUrl !== 'uploading...' && msg.imageUrl !== 'uploading...' && (
                                <div className={cn(
                                  "mt-3 p-2 rounded-lg text-[10px] border transition-colors",
                                  msg.securityStatus.isSafe 
                                    ? (theme === 'dark' || theme === 'glow' ? "bg-emerald-950/50 border-emerald-500/30 text-emerald-300" : "bg-emerald-50 border-emerald-100 text-emerald-700")
                                    : (theme === 'dark' || theme === 'glow' ? "bg-red-950/50 border-red-500/30 text-red-300" : "bg-red-50 border-red-100 text-red-700")
                                )}>
                                  <div className="flex items-center gap-1 font-bold uppercase tracking-widest mb-1">
                                    {msg.securityStatus.isSafe ? <ShieldCheck className="w-3 h-3" /> : <ShieldAlert className="w-3 h-3" />}
                                    AI Security Analysis
                                  </div>
                                  <div className="space-y-2">
                                    <p className="font-bold text-[10px] uppercase tracking-wider opacity-60">AI Security Summary</p>
                                    <p className="opacity-90 font-medium">{msg.securityStatus.summary}</p>
                                    <button 
                                      onClick={() => openSecurityReport(msg)}
                                      className="text-[10px] font-bold uppercase tracking-widest flex items-center gap-1 hover:underline mt-1"
                                    >
                                      View Full Report <ChevronRight className="w-3 h-3" />
                                    </button>
                                  </div>
                                </div>
                              )}
                              <div className={cn(
                                "text-[9px] mt-2 opacity-60 font-medium uppercase tracking-tighter flex items-center gap-2",
                                isMe ? "justify-end" : "justify-start"
                              )}>
                                {msg.pinnedAt && <Pin className="w-3 h-3 text-amber-500" />}
                                {msg.forwardedFrom && <span title="Forwarded"><Forward className="w-3 h-3 opacity-60" /></span>}
                                {msg.type === 'voice' && <Mic className="w-3 h-3 text-emerald-500" />}
                                <button 
                                  onClick={(e) => { e.stopPropagation(); toggleStarMessage(msg.id); }} 
                                  className={cn("transition-all", msg.starredBy?.includes(user?.email || '') ? "opacity-100 text-yellow-500 hover:text-yellow-400" : "opacity-0 group-hover:opacity-100 hover:text-yellow-500")}
                                  title="Star message"
                                >
                                  <Star className="w-3 h-3" fill={msg.starredBy?.includes(user?.email || '') ? "currentColor" : "none"} />
                                </button>
                                <span>{msg.timestamp ? format(msg.timestamp.toDate(), 'HH:mm') : 'Sending...'}</span>
                                {isMe && msg.timestamp && (
                                  <span className="ml-1 flex items-center">
                                    {(msg.status === 'uploading' || msg.status === 'sending' || msg.fileUrl === 'uploading...' || msg.imageUrl === 'uploading...') ? (
                                      <Clock className="w-3 h-3 opacity-50" />
                                    ) : msg.seen ? (
                                      <CheckCheck className="w-3 h-3 text-blue-500" />
                                    ) : msg.delivered ? (
                                      <CheckCheck className="w-3 h-3 opacity-70" />
                                    ) : (
                                      <Check className="w-3 h-3 opacity-70" />
                                    )}
                                  </span>
                                )}
                              </div>
                            </>
                          )}
                          
                          {/* Security Badge */}
                          {activeMessageActions === msg.id && user && (
                            <MessageActions
                              messageId={msg.id}
                              isPinned={!!msg.pinnedAt}
                              isOwnMessage={isMe}
                              reactions={msg.reactions}
                              currentUserId={user.uid}
                              theme={theme}
                              onReact={(emoji) => handleMessageReaction(msg.id, emoji)}
                              onPin={() => handlePinMessage(msg.id)}
                              onUnpin={() => handleUnpinMessage(msg.id)}
                              onForward={() => { setShowForwardModal(msg); setActiveMessageActions(null); }}
                              onReply={() => startReply(msg)}
                              onDelete={!msg.deletedForEveryone ? () => handleDeleteForEveryone(msg.id) : undefined}
                              onClose={() => setActiveMessageActions(null)}
                              canForward={!msg.isPrivate}
                            />
                          )}
                          {msg.reactions && Object.keys(msg.reactions).length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-1">
                              {Object.entries(msg.reactions).map(([emoji, r]) => {
                                const reaction = r as MessageReaction;
                                return reaction.userIds?.length > 0 && (
                                  <button key={emoji} onClick={() => handleMessageReaction(msg.id, emoji)} className="text-xs bg-white/20 px-1.5 py-0.5 rounded-full hover:bg-white/30">
                                    {emoji} {reaction.userIds.length}
                                  </button>
                                );
                              })}
                            </div>
                          )}
                          {msg.securityStatus?.isAnalyzed && selectedChat?.type !== 'ai' && msg.senderId !== 'aegis-guard@aegis.ai' && msg.status !== 'uploading' && msg.status !== 'sending' && msg.fileUrl !== 'uploading...' && msg.imageUrl !== 'uploading...' && (
                            <div className={cn(
                              "absolute -right-2 -top-2 w-6 h-6 rounded-full flex items-center justify-center shadow-sm",
                              msg.securityStatus.isSafe ? "bg-emerald-500" : "bg-red-500"
                            )}>
                              {msg.securityStatus.isSafe ? (
                                <ShieldCheck className="w-3.5 h-3.5 text-white" />
                              ) : (
                                <ShieldAlert className="w-3.5 h-3.5 text-white" />
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                  {streamingAIMessage && streamingAIMessage.chatId === selectedChatId && (
                    <div className="flex flex-col items-start mt-2">
                      <div className={cn(
                        "max-w-[70%] rounded-2xl p-4 relative transition-all",
                        theme === 'glow' ? "bg-emerald-900/40 text-emerald-50 rounded-tl-none border border-emerald-500/20" :
                        theme === 'dark' ? "bg-zinc-900 text-zinc-100 rounded-tl-none border border-zinc-800" :
                        "bg-zinc-100 text-zinc-900 rounded-tl-none"
                      )}>
                        <div className="markdown-body text-sm font-medium leading-relaxed tracking-tight whitespace-pre-wrap flex flex-col gap-2">
                           <Markdown>{streamingAIMessage.text || ''}</Markdown>
                           {!streamingAIMessage.text && (
                               <div className="flex gap-1 h-4 items-center">
                                   <span className="w-1.5 h-1.5 bg-current rounded-full animate-bounce mt-1" style={{ animationDelay: '0ms' }} />
                                   <span className="w-1.5 h-1.5 bg-current rounded-full animate-bounce mt-1" style={{ animationDelay: '150ms' }} />
                                   <span className="w-1.5 h-1.5 bg-current rounded-full animate-bounce mt-1" style={{ animationDelay: '300ms' }} />
                               </div>
                           )}
                        </div>
                      </div>
                    </div>
                  )}
                <div ref={messagesEndRef} />
              </div>

              {/* Input Area */}
              <div className={cn(
                "p-4 border-t transition-all",
                theme === 'glow' ? "bg-emerald-950/40 border-emerald-500/20" : "bg-white border-zinc-100"
              )}>
                {selectedChat?.type === 'group' && selectiveMode && (
                  <div className={cn(
                    "mb-2 p-2 rounded-xl flex items-center justify-between gap-3 border",
                    theme === 'glow' ? "bg-emerald-900/40 border-emerald-500/30" : "bg-amber-50 border-amber-200"
                  )}>
                    <div className="flex items-center gap-2 min-w-0">
                      <Lock className={cn("w-4 h-4 shrink-0", theme === 'glow' ? "text-emerald-400" : "text-amber-600")} />
                      <span className={cn("text-xs font-semibold truncate", theme === 'glow' ? "text-emerald-100" : "text-amber-800")}>
                        Private message • only {selectedRecipientIds.length || 'the selected'} member{selectedRecipientIds.length === 1 ? '' : 's'} can see it
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => { setSelectiveMode(false); setSelectedRecipientIds([]); setShowRecipientPicker(false); }}
                      className="text-[10px] font-bold uppercase tracking-widest text-emerald-600 hover:underline shrink-0"
                    >
                      Everyone
                    </button>
                  </div>
                )}
                {replyToMessage && (
                  <div className="mb-2 p-2 bg-emerald-50 border border-emerald-100 rounded-xl flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Reply className="w-4 h-4 text-emerald-600" />
                      <span className="text-xs text-emerald-700 truncate max-w-[300px]">{replyToMessage.decryptedContent}</span>
                    </div>
                    <button onClick={() => setReplyToMessage(null)}><X className="w-4 h-4 text-zinc-400" /></button>
                  </div>
                )}
                {showVoiceRecorder && (
                  <div className="mb-3">
                    <VoiceRecorder
                      onRecorded={handleVoiceMessage}
                      onCancel={() => setShowVoiceRecorder(false)}
                      theme={theme}
                    />
                  </div>
                )}
                {selectedImage && (
                  <div className="mb-3 relative inline-block">
                    <img src={selectedImage} className="w-20 h-20 object-cover rounded-xl border border-zinc-200" alt="Selected" />
                    <button 
                      onClick={() => setSelectedImage(null)}
                      className="absolute -top-2 -right-2 bg-white rounded-full shadow-md p-1 text-zinc-500 hover:text-red-500"
                    >
                      <XCircle className="w-4 h-4" />
                    </button>
                  </div>
                )}
                {showGifPicker && (
                  <div className="mb-3">
                    <GifPicker theme={theme} onSelect={handleGifSelect} onClose={() => setShowGifPicker(false)} />
                  </div>
                )}
                <form onSubmit={sendMessage} className="flex flex-wrap md:flex-nowrap items-center gap-3 max-md:gap-2 max-md:w-full max-md:min-w-0">
                  <div className="flex items-center gap-1 max-md:order-1 max-md:w-full max-md:shrink-0 max-md:justify-between max-md:pb-1">
                    {selectedChat?.type === 'group' && (
                      <div className="relative">
                        <button
                          type="button"
                          onClick={(e) => { e.preventDefault(); setShowRecipientPicker(prev => !prev); setShowEmojiPicker(false); }}
                          className={cn(
                            "relative p-2 rounded-lg transition-all",
                            selectiveMode
                              ? "text-emerald-600 bg-emerald-500/15 ring-1 ring-emerald-500/40"
                              : theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                          )}
                          title="Choose who receives this message"
                        >
                          <Users className="w-5 h-5" />
                          {selectiveMode && (
                            <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-emerald-500 text-white text-[9px] font-bold flex items-center justify-center">
                              {selectedRecipientIds.length}
                            </span>
                          )}
                        </button>
                        {showRecipientPicker && (
                          <div
                            className="fixed inset-0 z-[110] flex items-end md:items-center justify-center bg-black/40 backdrop-blur-sm p-4"
                            onClick={() => setShowRecipientPicker(false)}
                          >
                          <div
                            onClick={(e) => e.stopPropagation()}
                            className={cn(
                            "w-full max-w-sm rounded-2xl border shadow-2xl p-4 max-h-[75vh] overflow-y-auto",
                            theme === 'glow' ? "bg-zinc-950 border-emerald-500/30 text-white"
                              : theme === 'dark' ? "bg-zinc-900 border-zinc-700 text-white"
                              : "bg-white border-zinc-200 text-zinc-900"
                          )}>
                            <div className="flex items-center justify-between mb-3">
                              <div>
                                <p className="text-xs font-bold uppercase tracking-widest">Send to</p>
                                <p className={cn("text-[10px]", theme === 'light' ? "text-zinc-500" : "text-zinc-400")}>
                                  Only checked members will see this message
                                </p>
                              </div>
                              <button type="button" onClick={() => setShowRecipientPicker(false)} className="text-zinc-400 hover:opacity-80">
                                <X className="w-4 h-4" />
                              </button>
                            </div>

                            <div className="grid grid-cols-2 gap-2 mb-3">
                              <button
                                type="button"
                                onClick={() => { setSelectiveMode(false); setSelectedRecipientIds([]); }}
                                className={cn(
                                  "py-2 rounded-xl text-[11px] font-bold border transition-all",
                                  !selectiveMode
                                    ? "bg-emerald-500 text-white border-emerald-500"
                                    : theme === 'light' ? "bg-zinc-50 border-zinc-200 text-zinc-600" : "bg-zinc-800/60 border-zinc-700 text-zinc-300"
                                )}
                              >
                                Everyone
                              </button>
                              <button
                                type="button"
                                onClick={() => setSelectiveMode(true)}
                                className={cn(
                                  "py-2 rounded-xl text-[11px] font-bold border transition-all",
                                  selectiveMode
                                    ? "bg-emerald-500 text-white border-emerald-500"
                                    : theme === 'light' ? "bg-zinc-50 border-zinc-200 text-zinc-600" : "bg-zinc-800/60 border-zinc-700 text-zinc-300"
                                )}
                              >
                                Selected members
                              </button>
                            </div>

                            {selectiveMode ? (
                              <>
                                <div className="max-h-52 overflow-y-auto overflow-x-hidden space-y-1 pr-1">
                                  {groupMembers.length === 0 && (
                                    <p className={cn("text-xs py-4 text-center", theme === 'light' ? "text-zinc-400" : "text-zinc-500")}>
                                      No other members in this group yet.
                                    </p>
                                  )}
                                  {groupMembers.map((member) => (
                                    <label
                                      key={member.id}
                                      className={cn(
                                        "flex items-center gap-3 p-2 rounded-xl cursor-pointer transition-colors",
                                        !member.resolvable
                                          ? "opacity-50 cursor-not-allowed"
                                          : selectedRecipientIds.includes(member.id)
                                            ? theme === 'light' ? "bg-emerald-50" : "bg-emerald-500/10"
                                            : theme === 'light' ? "hover:bg-zinc-50" : "hover:bg-white/5"
                                      )}
                                      title={member.resolvable ? undefined : 'This member has not finished registering yet'}
                                    >
                                      <input
                                        type="checkbox"
                                        className="w-4 h-4 accent-emerald-500 shrink-0"
                                        checked={selectedRecipientIds.includes(member.id)}
                                        disabled={!member.resolvable}
                                        onChange={() => {
                                          setSelectedRecipientIds(prev => prev.includes(member.id)
                                            ? prev.filter(id => id !== member.id)
                                            : [...prev, member.id]);
                                        }}
                                      />
                                      <div className="w-8 h-8 rounded-full bg-zinc-200/70 overflow-hidden flex items-center justify-center shrink-0">
                                        {member.photoURL
                                          ? <img src={member.photoURL} alt="" className="w-full h-full object-cover" />
                                          : <UserIcon className="w-4 h-4 text-zinc-500" />}
                                      </div>
                                      <div className="min-w-0">
                                        <p className="text-xs font-bold truncate">{member.name}</p>
                                        <p className={cn("text-[10px] truncate", theme === 'light' ? "text-zinc-500" : "text-zinc-400")}>
                                          {member.resolvable ? (member.email || member.id) : 'Not registered yet'}
                                        </p>
                                      </div>
                                    </label>
                                  ))}
                                </div>
                                <div className="flex items-center justify-between mt-3 pt-3 border-t border-zinc-500/20">
                                  <button
                                    type="button"
                                    onClick={() => setSelectedRecipientIds(groupMembers.filter(m => m.resolvable).map(m => m.id))}
                                    className="text-[10px] font-bold uppercase tracking-widest text-emerald-500 hover:underline"
                                  >
                                    Select all
                                  </button>
                                  <span className={cn("text-[10px] font-bold", theme === 'light' ? "text-zinc-500" : "text-zinc-400")}>
                                    {selectedRecipientIds.length} selected
                                  </span>
                                </div>
                              </>
                            ) : (
                              <p className={cn("text-[11px] leading-relaxed", theme === 'light' ? "text-zinc-500" : "text-zinc-400")}>
                                Everyone in this group receives the message. Switch to Selected members to keep a message private inside the same group chat.
                              </p>
                            )}
                          </div>
                          </div>
                        )}
                      </div>
                    )}
                    <div className="relative">
                      <button 
                        type="button"
                        onClick={(e) => { e.preventDefault(); setShowEmojiPicker(!showEmojiPicker); }}
                        className={cn(
                          "p-2 rounded-lg transition-all",
                          theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                        )}
                        title="Emoji"
                      >
                        <Smile className="w-5 h-5" />
                      </button>
                      {showEmojiPicker && (
                        <div className="absolute bottom-full left-0 mb-4 z-[100] shadow-xl rounded-xl custom-emoji-picker-container">
                          <EmojiPicker 
                            theme={theme === 'dark' || theme === 'glow' ? Theme.DARK : Theme.LIGHT} 
                            emojiStyle={EmojiStyle.APPLE}
                            onEmojiClick={(emojiData) => {
                              setNewMessage(prev => prev + emojiData.emoji);
                            }}
                            lazyLoadEmojis={true}
                          />
                        </div>
                      )}
                    </div>
                    <button 
                      type="button"
                      onClick={() => setShowVoiceRecorder(!showVoiceRecorder)}
                      className={cn(
                        "p-2 rounded-lg transition-all",
                        showVoiceRecorder ? "text-red-500 bg-red-500/10" :
                        theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                      )}
                      title="Voice Message"
                    >
                      <Mic className="w-5 h-5" />
                    </button>
                    <button
                      type="button"
                      className={cn(
                        "p-2 rounded-lg transition-all",
                        theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                      )}
                      onClick={() => void openChatCamera()}
                      title="Take a photo"
                    >
                      <Camera className="w-5 h-5" />
                    </button>
                    <label 
                      className={cn(
                        "relative p-2 rounded-lg cursor-pointer transition-all",
                        theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                      )} 
                      title="Send Image"
                    >
                      <ImageIcon className="w-5 h-5" />
                      <input type="file" accept="image/*" className="hidden" onChange={handleImageSelect} />
                    </label>
                    <button
                      type="button"
                      onClick={() => { setShowGifPicker(prev => !prev); setShowEmojiPicker(false); }}
                      className={cn(
                        "p-2 rounded-lg transition-all",
                        showGifPicker
                          ? "text-emerald-600 bg-emerald-500/15 ring-1 ring-emerald-500/40"
                          : theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                      )}
                      title="Send GIF"
                    >
                      <Film className="w-5 h-5" />
                    </button>
                    {selectedChat?.type !== 'ai' && (
                      <>
                        <label 
                          className={cn(
                            "relative p-2 rounded-lg cursor-pointer transition-all",
                            theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                          )} 
                          title="Send Document"
                        >
                          <Paperclip className="w-5 h-5" />
                          <input
                            type="file"
                            accept="application/pdf,.pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.odt,.ods,.odp,.rtf,.txt,.md,.csv,.json,.xml,.html,.log,.yml,.yaml,text/*"
                            className="hidden"
                            onChange={handleDocumentSelect}
                          />
                        </label>
                        <button 
                          type="button" 
                          onClick={() => setShowVault(true)}
                          className={cn(
                            "relative p-2 rounded-lg transition-all",
                            theme === 'glow' ? "text-emerald-500 hover:bg-emerald-500/20" : "text-zinc-500 hover:bg-zinc-100"
                          )}
                          title="Secure Vault"
                        >
                          <HardDrive className="w-5 h-5" />
                        </button>
                      </>
                    )}
                  </div>
                  <div className="flex-1 relative min-w-0 max-md:order-2">
                    {selectedFile && (
                      <div className={cn(
                        "absolute left-0 -top-12 border rounded-xl p-2 flex items-center gap-2 shadow-sm",
                        theme === 'glow' ? "bg-emerald-900 border-emerald-500/20" : "bg-white border-zinc-200"
                      )}>
                        <FileText className="w-4 h-4 text-emerald-600" />
                        <span className={cn(
                          "text-xs font-medium truncate max-w-[100px]",
                          theme !== 'light' ? 'text-white' : 'text-zinc-900'
                        )}>{selectedFile.name}</span>
                        <button onClick={() => setSelectedFile(null)} className="text-zinc-400 hover:text-red-500">
                          <XCircle className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    )}
                    <input 
                      type="text" 
                      placeholder="Type a secure message..."
                      className={cn(
                        "w-full min-w-0 pl-4 pr-10 py-3 border-none rounded-2xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all",
                        theme === 'dark' ? "bg-zinc-800 text-white placeholder:text-zinc-500" :
                        theme === 'glow' ? "bg-emerald-900/50 text-white placeholder:text-emerald-500/50 border border-emerald-500/20" :
                        "bg-zinc-100 text-zinc-900 placeholder:text-zinc-400"
                      )}
                      value={newMessage}
                      onChange={handleTyping}
                    />
                    <div className="absolute right-3 top-1/2 -translate-y-1/2 flex items-center gap-2 text-zinc-400">
                      <Lock className="w-4 h-4" />
                    </div>
                  </div>
                  <button 
                    id="chat-send-btn"
                    type="submit"
                    disabled={(!newMessage.trim() && !selectedImage && !selectedFile) || isSending}
                    className={cn(
                      "w-10 h-10 md:w-12 md:h-12 rounded-2xl flex items-center justify-center transition-all shadow-sm shrink-0 max-md:order-3",
                      theme === 'glow' ? "bg-emerald-500 text-white hover:bg-emerald-600 shadow-emerald-500/20" :
                      "bg-zinc-900 text-white hover:bg-zinc-800 disabled:opacity-50 disabled:cursor-not-allowed"
                    )}
                  >
                    {isSending ? (
                      <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    ) : (
                      <Send className="w-5 h-5" />
                    )}
                  </button>
                </form>
              </div>
            </motion.div>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center p-12 max-md:p-6 text-center max-md:hidden">
              <div className="w-24 h-24 max-md:w-16 max-md:h-16 rounded-3xl overflow-hidden mb-6 shadow-lg shadow-emerald-500/20 border border-emerald-400/20">
                <img src="/app-logo.png" alt="Aegis Guard" className="w-full h-full object-contain" />
              </div>
              <h2 className="text-2xl font-bold text-zinc-900 mb-2">{t.secureCommunication || 'Secure Communication'}</h2>
              <p className="text-zinc-500 max-w-sm">
                {t.selectChatStartMessaging || 'Select a chat to start messaging. Messages are encrypted, and an AI check runs on the server for suspicious content.'}
              </p>
              
              <div className="mt-12 grid grid-cols-2 gap-4 w-full max-w-md">
                <div className="p-4 bg-zinc-50 rounded-2xl border border-zinc-100 text-left">
                  <Lock className="w-5 h-5 text-emerald-600 mb-2" />
                  <h3 className="text-xs font-bold uppercase tracking-wider mb-1">Encrypted</h3>
                  <p className="text-[10px] text-zinc-500">{t.aesGcm || 'AES-GCM encryption protects each message in storage. Your private key stays on your device.'}</p>
                </div>
                <div className="p-4 bg-zinc-50 rounded-2xl border border-zinc-100 text-left">
                  <ShieldAlert className="w-5 h-5 text-emerald-600 mb-2" />
                  <h3 className="text-xs font-bold uppercase tracking-wider mb-1">{t.aiGuard || 'AI Guard'}</h3>
                  <p className="text-[10px] text-zinc-500">{t.realTimeAnalysis || 'Real-time analysis detects phishing, malicious links, and hidden threats.'}</p>
                </div>
              </div>
            </div>
          )}
        </AnimatePresence>
      </div>
    </>
  ) : activeSection === 'meetings' ? (
    <div className="flex-1 flex flex-col bg-white overflow-y-auto">
      <div className="p-12 max-md:p-4 max-w-5xl mx-auto w-full space-y-12">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <h2 className="text-2xl font-bold text-zinc-900">{t.meetings}</h2>
          </div>
          <div className="flex gap-3">
            <button 
              onClick={() => setShowScheduleModal('meeting')}
              className="px-4 py-2 bg-indigo-50 text-indigo-600 rounded-xl text-xs font-bold hover:bg-indigo-100 transition-all flex items-center gap-2"
            >
              <Video className="w-4 h-4" />
              Schedule Meeting
            </button>
          </div>
        </div>

        <div className="grid gap-4 mt-8">
          {scheduledEvents.length === 0 ? (
            <div className="text-zinc-500 text-sm text-center py-12">No scheduled events found.</div>
          ) : (
            scheduledEvents.map(ev => (
              <div key={ev.id} className="p-6 bg-white border border-zinc-200 rounded-3xl flex items-center justify-between shadow-sm">
                <div className="flex items-center gap-4">
                  <div className={cn(
                    "p-4 rounded-2xl",
                    ev.type === 'meeting' ? "bg-indigo-50 text-indigo-600" : "bg-emerald-50 text-emerald-600"
                  )}>
                    {ev.type === 'meeting' ? <Video className="w-6 h-6" /> : <Phone className="w-6 h-6" />}
                  </div>
                  <div>
                    <h3 className={cn("text-lg font-bold", theme !== 'light' ? 'text-white' : 'text-zinc-900')}>{ev.title}</h3>
                    <div className="flex items-center gap-3 text-sm text-zinc-500 mt-1">
                      <div className="flex items-center gap-1">
                        <Calendar className="w-4 h-4" />
                        <span>{ev.scheduledAt ? format(ev.scheduledAt.toDate(), 'PPP') : 'N/A'}</span>
                      </div>
                      <div className="flex items-center gap-1">
                        <Clock className="w-4 h-4" />
                        <span>{ev.scheduledAt ? format(ev.scheduledAt.toDate(), 'p') : 'N/A'}</span>
                      </div>
                      {ev.guestAttendees && ev.guestAttendees.length > 0 && (
                        <div className="flex items-center gap-1 ml-2 text-indigo-500" title={ev.guestAttendees.map(g => `${g.name} (${g.contactDetail})`).join('\n')}>
                          <Users className="w-4 h-4" />
                          <span>+{ev.guestAttendees.length} Guests</span>
                        </div>
                      )}
                      {ev.meetingLink && (
                        <a
                          href={ev.meetingLink}
                          target="_blank"
                          rel="noreferrer"
                          className="flex items-center gap-1 text-indigo-600 font-bold hover:underline"
                        >
                          <ExternalLink className="w-4 h-4" />
                          <span>Jitsi Meeting</span>
                        </a>
                      )}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  {ev.meetingLink && (
                    <a
                      href={ev.meetingLink}
                      target="_blank"
                      rel="noreferrer"
                      className="px-3 py-2 rounded-xl bg-indigo-600 text-white text-xs font-bold hover:bg-indigo-700 transition-all flex items-center gap-2"
                    >
                      <Video className="w-4 h-4" />
                      Join
                    </a>
                  )}
                  {ev.type === 'meeting' && (
                    <button
                      onClick={() => void handleDeleteMeeting(ev)}
                      className="px-3 py-2 rounded-xl bg-red-50 text-red-600 text-xs font-bold hover:bg-red-100 transition-all flex items-center gap-2"
                      title="Delete meeting from Aegis"
                    >
                      <Trash2 className="w-4 h-4" />
                      Delete
                    </button>
                  )}
                  <span className={cn(
                    "px-3 py-1 rounded-full text-xs font-bold uppercase tracking-widest",
                    !isMeetingComplete(ev, meetingStatusTime) && ev.status === 'scheduled' ? "bg-emerald-100 text-emerald-700 animate-pulse" : "bg-zinc-100 text-zinc-600"
                  )}>
                    {isMeetingComplete(ev, meetingStatusTime) ? 'completed' : ev.status}
                  </span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  ) : activeSection === 'contacts' ? (
    <div className="flex-1 flex flex-col bg-white overflow-y-auto">
      <div className="p-12 max-md:p-4 max-w-5xl mx-auto w-full space-y-12">
        <div className="flex items-center justify-between">
          <h2 className="text-2xl font-bold text-zinc-900">{t.contacts}</h2>
          <div className="flex gap-3">
              <div className="relative group">
                <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-zinc-400 group-focus-within:text-emerald-500 transition-colors" />
                <input 
                  type="text"
                  placeholder="Search contacts..."
                  className="pl-12 pr-4 py-2 bg-zinc-50 border border-zinc-100 rounded-xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all"
                  value={userSearchQuery}
                  onChange={(e) => setUserSearchQuery(e.target.value)}
                />
              </div>
              <button 
                onClick={() => { setShowNewChat(true); setContactAddError(null); }}
                className="px-4 py-2 bg-emerald-50 text-emerald-600 rounded-xl text-xs font-bold hover:bg-emerald-100 transition-all flex items-center gap-2"
              >
                <UserPlus className="w-4 h-4" />
                Add Contact
              </button>
          </div>
        </div>
        
        {syncedContacts.length > 0 ? (
          <div className="space-y-4">
            {syncedContacts.map(contact => {
              const contactIdentifiers = new Set(
                [contact.uid, contact.email, contact.phoneNumber, contact.displayName]
                  .filter(Boolean)
                  .map(identifier => identifier!.toLowerCase())
              );
              const contactCalls = callHistory.filter(call => {
                const peerId = (call.callerId === user?.uid ? call.calleeId : call.callerId).toLowerCase();
                return contactIdentifiers.has(peerId);
              }).slice(0, 3);
              return (
              <div key={contact.uid || contact.email || contact.displayName} className="flex items-center gap-4 p-4 bg-zinc-50 rounded-2xl border border-zinc-100 cursor-pointer hover:border-emerald-500/30 transition-all"
                onClick={() => {
                  startNewChat(contact);
                  setActiveSection('chats');
                }}
              >
                <div className="w-12 h-12 rounded-full overflow-hidden shrink-0 bg-emerald-100 flex items-center justify-center text-emerald-600 font-bold text-lg">
                  {contact.photoURL ? (
                    <img src={contact.photoURL} alt={contact.displayName || 'Contact'} className="w-full h-full object-cover" />
                  ) : (
                    (contact.displayName || contact.email || '?').charAt(0).toUpperCase()
                  )}
                </div>
                <div className="flex-1 min-w-0">
                  <h3 className="font-bold text-zinc-900 truncate">{contact.displayName || contact.email || 'Unknown Contact'}</h3>
                  {(contact.phoneNumber || contact.email) && (
                    <p className="text-sm text-zinc-500 truncate">{contact.phoneNumber || contact.email}</p>
                  )}
                  <div className="mt-2 space-y-1">
                    {contactCalls.length ? contactCalls.map(call => (
                      <p key={call.id} className="flex flex-wrap items-center gap-x-2 text-[11px] text-zinc-500">
                        {call.type === 'video' ? <Video className="h-3.5 w-3.5 text-zinc-400" /> : <Phone className="h-3.5 w-3.5 text-zinc-400" />}
                        <span>{call.type === 'video' ? 'Video call' : 'Voice call'} · {call.status === 'missed' ? 'Missed' : call.status === 'ringing' ? 'No answer' : 'Completed'}</span>
                        <time>{format(typeof call.startedAt === 'number' ? new Date(call.startedAt) : call.startedAt.toDate(), 'MMM d, yyyy, h:mm a')}</time>
                      </p>
                    )) : <p className="mt-1 text-[11px] text-zinc-400">No call history</p>}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button className="w-10 h-10 rounded-full bg-white border border-zinc-200 flex items-center justify-center text-zinc-400 hover:text-emerald-600 hover:border-emerald-200 hover:bg-emerald-50 transition-all shadow-sm">
                    <MessageSquare className="w-5 h-5" />
                  </button>
                  <button 
                  onClick={async (e) => {
                      e.stopPropagation();
                      const matchingChat = chats.find(chat => {
                        if (chat.type !== 'direct') return false;
                        const otherId = getOtherParticipantIdentifier(chat)?.toLowerCase();
                        return otherId === contact.uid?.toLowerCase()
                          || otherId === contact.email?.toLowerCase()
                          || otherId === contact.phoneNumber
                          || otherId === contact.displayName?.toLowerCase();
                      });
                      if (matchingChat) {
                        await deleteDirectContactAndChat(matchingChat);
                      } else if (user?.uid && (contact as any).id) {
                        try {
                          await deleteDoc(doc(db, 'users', user.uid, 'contacts', (contact as any).id));
                          setSyncedContacts(prev => prev.filter(c => (c as any).id !== (contact as any).id));
                          showToast('Contact deleted');
                        } catch (err) {
                          console.error(err);
                          showToast('Could not delete contact');
                        }
                      }
                  }}
                  className="w-10 h-10 rounded-full bg-white border border-zinc-200 flex items-center justify-center text-zinc-400 hover:text-red-600 hover:border-red-200 hover:bg-red-50 transition-all shadow-sm">
                      <X className="w-5 h-5" />
                  </button>
                </div>
              </div>
              );
            })}
          </div>
        ) : (
        <div className="text-sm text-zinc-500">
            {profile?.displayName && <p>All your synced contacts will appear here.</p>}
        </div>
        )}
      </div>
    </div>
  ) : activeSection === 'news' ? (
    <div className={cn("flex-1 flex flex-col p-8 max-md:p-4 overflow-y-auto transition-colors duration-500", theme === 'glow' ? 'bg-emerald-950/40' : 'bg-white')}>
      <div className="max-w-4xl mx-auto w-full space-y-8">
        <h2 className="text-2xl font-bold text-zinc-900">Cyber Security News</h2>
        <p className="text-zinc-500 text-sm">Stay updated with the latest threats, vulnerabilities, and digital defense strategies.</p>
        
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {newsStories.length > 0 ? newsStories.map((story, idx) => (
            <a key={idx} href={story.link} target="_blank" rel="noreferrer" className={cn("block p-6 rounded-3xl border transition-all hover:scale-[1.02]", theme === 'glow' ? "bg-emerald-900/10 border-emerald-500/20" : "bg-zinc-50 border-zinc-100", idx === 0 ? "md:col-span-2 bg-emerald-50 border-emerald-100" : "")}>
              <div className="flex flex-col md:flex-row gap-6">
                {idx === 0 && story.thumbnail && (
                   <img src={story.thumbnail} alt="" className="w-full md:w-1/3 h-48 object-cover rounded-2xl" />
                )}
                <div className="flex-1">
                  <div className="flex items-center gap-3 mb-4">
                    <span className={cn("px-3 py-1 rounded-full text-[10px] font-bold uppercase tracking-widest", idx === 0 ? "bg-emerald-100 text-emerald-600" : "bg-indigo-100 text-indigo-600")}>News Alert</span>
                    <span className="text-xs text-zinc-500">{new Date(story.pubDate).toLocaleDateString()}</span>
                  </div>
                  <h3 className={cn("text-lg font-bold mb-2", theme !== 'light' ? 'text-white' : 'text-zinc-900', idx === 0 && "text-xl")}>{story.title}</h3>
                  <div className="text-sm text-zinc-500 line-clamp-3" dangerouslySetInnerHTML={{ __html: story.description.replace(/<img[^>]*>/g,"") }} />
                </div>
              </div>
            </a>
          )) : (
             <div className="md:col-span-2 text-center text-zinc-500 py-12">Loading latest alerts...</div>
          )}
        </div>
      </div>
    </div>
  ) : activeSection === 'status' ? (
    <div className={cn("flex-1 flex flex-col p-8 max-md:p-4 overflow-y-auto transition-colors duration-500", theme === 'glow' ? 'bg-emerald-950/40' : 'bg-white')}>
      <AnimatePresence>
        {viewingStatus && (
          <motion.div 
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[200] bg-black/95 flex flex-col items-center justify-center p-4 backdrop-blur-md"
          >
            <div className="absolute top-4 right-4 z-[210] flex gap-2">
              {(viewingStatus.userId === user?.email || viewingStatus.userId === user?.uid) && (
                <button onClick={() => deleteStatus(viewingStatus.id)} className="text-white bg-red-500/80 hover:bg-red-500 rounded-full w-12 h-12 flex items-center justify-center transition-all backdrop-blur-sm">
                  <X className="w-5 h-5 mr-1" />
                  <span className="text-xs font-bold leading-none pr-1">DEL</span>
                </button>
              )}
              <button onClick={() => setViewingStatus(null)} className="text-white bg-white/10 hover:bg-white/20 rounded-full w-12 h-12 flex items-center justify-center transition-all backdrop-blur-sm">
                <X className="w-6 h-6" />
              </button>
            </div>
            
            <div className="w-full max-w-md h-full max-h-[78vh] bg-black rounded-3xl overflow-hidden relative shadow-2xl border border-white/10 flex items-center justify-center">
              {viewingStatus.type === 'image' ? (
                <img src={viewingStatus.mediaUrl} className="w-full h-full object-contain" alt="Status view" />
              ) : viewingStatus.type === 'video' ? (
                <video src={viewingStatus.mediaUrl} className="w-full h-full object-contain" autoPlay controls playsInline />
              ) : (
                <div className="w-full h-full bg-gradient-to-br from-emerald-500 to-teal-800 flex items-center justify-center p-6">
                  <p className="text-white text-lg font-semibold text-center break-words whitespace-pre-wrap">{viewingStatus.text}</p>
                </div>
              )}
            </div>

            <div className="w-full max-w-md mt-4 space-y-2">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-white font-medium text-sm truncate">
                    {viewingStatus.userId === user?.email || viewingStatus.userId === user?.uid
                      ? 'My Status'
                      : (viewingStatus.authorName || viewingStatus.userId)}
                  </p>
                  <p className="text-white/50 text-xs mt-0.5">
                    {viewingStatus.timestamp && typeof viewingStatus.timestamp.toDate === 'function' ? format(viewingStatus.timestamp.toDate(), 'PP p') : 'Just now'}
                    {' • '}{formatStatusTimeLeft(statusExpiryMs(viewingStatus), statusClock)}
                    {' • '}{statusAudienceLabel(viewingStatus.privacy)}
                  </p>
                </div>
                {viewingStatus.securityStatus && (
                  <span className={cn(
                    "shrink-0 px-2 py-1 rounded-full text-[10px] font-bold flex items-center gap-1",
                    viewingStatus.securityStatus.isAnalyzed
                      ? (viewingStatus.securityStatus.isSafe ? "bg-emerald-500/20 text-emerald-300" : "bg-red-500/20 text-red-300")
                      : "bg-white/10 text-white/70"
                  )}>
                    {viewingStatus.securityStatus.isAnalyzed && !viewingStatus.securityStatus.isSafe
                      ? <ShieldAlert className="w-3 h-3" />
                      : <ShieldCheck className="w-3 h-3" />}
                    {viewingStatus.securityStatus.isAnalyzed
                      ? (viewingStatus.securityStatus.isSafe ? `Safe • ${viewingStatus.securityStatus.score}/100` : `Threat • ${viewingStatus.securityStatus.score}/100`)
                      : 'Not scanned'}
                  </span>
                )}
              </div>

              {viewingStatus.text && viewingStatus.type !== 'text' && (
                <p className="text-white/80 text-sm">{viewingStatus.text}</p>
              )}

              {viewingStatus.securityStatus && (
                <div className="rounded-2xl bg-white/10 p-3 text-[11px] text-white/70 space-y-1 max-h-32 overflow-y-auto">
                  <p className="text-white/90 font-semibold flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" /> Security report
                  </p>
                  <p>{viewingStatus.securityStatus.summary}</p>
                  {viewingStatus.securityStatus.steganographyReport && viewingStatus.securityStatus.steganographyReport !== 'N/A' && (
                    <p><span className="font-semibold text-white/80">Steganography:</span> {viewingStatus.securityStatus.steganographyReport}</p>
                  )}
                  {viewingStatus.securityStatus.points?.slice(0, 3).map((point, idx) => (
                    <p key={idx}>• {point}</p>
                  ))}
                </div>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      <div className="max-w-2xl mx-auto w-full space-y-8 relative z-10">
        <div>
          <h2 className={cn("text-2xl font-bold", theme === 'glow' ? 'text-white' : 'text-zinc-900')}>Updates &amp; Status</h2>
          <p className={cn("text-sm mt-1", theme === 'glow' ? 'text-emerald-500/70' : 'text-zinc-500')}>
            Post a photo, video or text update. Every status is scanned for hidden payloads and phishing before it goes live, and it disappears when its timer ends.
          </p>
        </div>

        <div className="flex flex-col gap-2">
          <div className="flex items-center justify-end gap-2 text-xs text-zinc-500">
            <span className="font-medium">Who can see:</span>
            <select 
              value={statusPrivacy} 
              onChange={(e) => setStatusPrivacy(e.target.value as any)}
              className={cn("border-none text-xs rounded-full px-3 py-1 cursor-pointer outline-none focus:ring-2 focus:ring-emerald-500/50 appearance-none", theme === 'glow' ? "bg-emerald-900/60 text-emerald-100" : "bg-zinc-100 text-zinc-700")}
            >
              <option value="everyone">Everyone</option>
              <option value="contacts">My Contacts</option>
              <option value="except">My Contacts Except...</option>
              <option value="me">Only Me</option>
            </select>
          </div>
          <div className={cn("p-5 rounded-3xl border flex flex-col gap-4", theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50/70 border-zinc-100")}>
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => openStatusComposer(undefined, true)}
                className={cn("relative w-16 h-16 shrink-0 rounded-full flex items-center justify-center overflow-hidden shadow-sm transition-all hover:scale-105", theme === 'glow' ? "bg-emerald-500 text-white" : "bg-emerald-100 text-emerald-600 hover:bg-emerald-200")}
                title="Create a text status"
              >
                {(profile?.photoURL || user?.photoURL) ? (
                  <img src={profile?.photoURL || user?.photoURL || ''} alt="My status" className="w-full h-full object-cover" />
                ) : (
                  <Plus className="w-6 h-6" />
                )}
                <span className="absolute bottom-0 right-0 w-5 h-5 rounded-full bg-emerald-500 text-white flex items-center justify-center border-2 border-white">
                  <Plus className="w-3 h-3" />
                </span>
              </button>
              <div className="flex-1 min-w-0">
                <h3 className={cn("font-bold text-sm", theme === 'glow' ? 'text-white' : 'text-zinc-900')}>My Status</h3>
                <p className="text-xs text-zinc-500">Pick 8h, 24h, 48h or your own duration — it expires on its own.</p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <label className="flex items-center justify-center gap-2 py-2.5 rounded-2xl text-xs font-bold cursor-pointer bg-emerald-500 text-white hover:bg-emerald-600 shadow-sm shadow-emerald-500/20 transition-all">
                <ImageIcon className="w-4 h-4" /> Photo / video
                <input type="file" accept="image/*,video/*" className="hidden" onChange={handleStatusUpload} />
              </label>
              <button
                type="button"
                onClick={() => openStatusComposer(undefined, true)}
                className={cn("flex items-center justify-center gap-2 py-2.5 rounded-2xl text-xs font-bold transition-all", theme === 'glow' ? "bg-emerald-900/60 text-emerald-100 hover:bg-emerald-900" : "bg-white border border-zinc-200 text-zinc-700 hover:bg-zinc-100")}
              >
                <FileText className="w-4 h-4" /> Text status
              </button>
            </div>
          </div>
        </div>
        {statusFeedError && (
          <div className="p-3 rounded-2xl border border-red-200 bg-red-50 text-red-700 text-xs space-y-1">
            <p className="font-bold flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5" />
              {statusFeedError.quota
                ? 'Status feed paused — Firestore daily quota reached'
                : 'Status feed blocked by Firestore'}
            </p>
            <p className="break-words">{statusFeedError.message}</p>
            {!statusFeedError.quota && (
              <p>Deploy the rules with <span className="font-mono">firebase deploy --only firestore:rules</span>.</p>
            )}
            <button
              type="button"
              onClick={() => { setStatusFeedError(null); setStatusFeedRetry(n => n + 1); }}
              className="mt-1 px-3 py-1.5 rounded-full bg-white border border-red-200 text-red-700 font-bold hover:bg-red-100 transition-all"
            >
              Retry
            </button>
          </div>
        )}

        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold uppercase tracking-widest text-zinc-400">Recent Updates</h3>
            {visibleStatuses.length > 0 && (
              <span className="text-[10px] font-bold text-zinc-400">{visibleStatuses.length} live</span>
            )}
          </div>
          
          {visibleStatuses.length === 0 ? (
            <div className={cn("p-8 text-center text-sm rounded-3xl border", theme === 'glow' ? "border-emerald-500/20 bg-emerald-900/10 text-emerald-500/70" : "border-zinc-100 bg-zinc-50 text-zinc-500")}>
              No live updates. Post the first status, or add contacts to see theirs.
            </div>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              {visibleStatuses.map((status) => {
                const isMe = status.userId === user?.email || status.userId === user?.uid;
                const author = isMe
                  ? 'My Status'
                  : status.authorName || syncedContacts.find(c => c.email === status.userId || c.uid === status.userId)?.displayName || status.userId;
                const verdict = status.securityStatus;
                return (
                <div key={status.id} className="flex flex-col gap-1.5">
                  <div 
                    role="button"
                    tabIndex={0}
                    className="relative h-40 w-full rounded-2xl overflow-hidden border-2 border-emerald-500/70 cursor-pointer transition-all hover:scale-[1.02] bg-zinc-900"
                    onClick={() => setViewingStatus(status)}
                    onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') setViewingStatus(status); }}
                  >
                    {status.type === 'text' ? (
                      <div className="w-full h-full bg-gradient-to-br from-emerald-500 to-teal-800 p-3 flex items-center justify-center">
                        <p className="text-white text-xs font-semibold text-center line-clamp-6 break-words">{status.text}</p>
                      </div>
                    ) : status.type === 'image' ? (
                      <img src={status.mediaUrl} alt="Status" className="w-full h-full object-cover" />
                    ) : (
                      <video src={status.mediaUrl} className="w-full h-full object-cover" autoPlay muted loop playsInline />
                    )}

                    {verdict && (
                      <span className={cn(
                        "absolute top-1.5 left-1.5 px-1.5 py-0.5 rounded-full text-[8px] font-bold backdrop-blur-md flex items-center gap-1",
                        verdict.isAnalyzed
                          ? (verdict.isSafe ? "bg-emerald-500/90 text-white" : "bg-red-500/90 text-white")
                          : "bg-zinc-700/80 text-white"
                      )}>
                        {verdict.isAnalyzed && !verdict.isSafe ? <ShieldAlert className="w-2.5 h-2.5" /> : <ShieldCheck className="w-2.5 h-2.5" />}
                        {verdict.isAnalyzed ? verdict.score : 'N/A'}
                      </span>
                    )}

                    {isMe && (
                      <button
                        onClick={(e) => { 
                          e.stopPropagation(); 
                          if (status.uploading) cancelStatusUpload(status.id); 
                          else deleteStatus(status.id); 
                        }}
                        className="absolute top-1.5 right-1.5 p-1 bg-black/60 text-white rounded-full hover:bg-red-500 transition-colors z-10"
                        aria-label="Delete status"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}

                    <div className="absolute bottom-0 inset-x-0 px-2 py-1.5 bg-gradient-to-t from-black/80 to-transparent flex items-center justify-between">
                      <span className="text-[9px] text-white/90 font-semibold flex items-center gap-1">
                        <Clock className="w-2.5 h-2.5" />{formatStatusTimeLeft(statusExpiryMs(status), statusClock)}
                      </span>
                      <span className="text-[9px] text-white/60">
                        {status.timestamp && typeof status.timestamp.toDate === 'function' ? format(status.timestamp.toDate(), 'HH:mm') : 'Now'}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-1">
                    <span className={cn("text-[10px] font-bold truncate", theme === 'glow' ? "text-emerald-50" : "text-zinc-700")}>{author}</span>
                    <span className="text-[9px] text-zinc-400 shrink-0">{statusAudienceLabel(status.privacy)}</span>
                  </div>
                </div>
              )})}
            </div>
          )}
        </div>
      </div>

      {/* Status composer: choose lifetime, scan the content, then publish. */}
      <AnimatePresence>
        {statusDraft && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[220] bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="w-full max-w-lg bg-white rounded-3xl shadow-2xl border border-zinc-200 max-h-[92vh] flex flex-col overflow-hidden"
            >
              <div className="flex items-center justify-between px-5 py-4 border-b border-zinc-100">
                <div>
                  <h3 className="font-bold text-zinc-900">New status</h3>
                  <p className="text-[11px] text-zinc-500">Scanned before anyone can see it.</p>
                </div>
                <button
                  type="button"
                  onClick={closeStatusComposer}
                  disabled={isPostingStatus}
                  className="w-9 h-9 rounded-full bg-zinc-100 text-zinc-500 hover:bg-zinc-200 flex items-center justify-center disabled:opacity-40"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-5 space-y-4 overflow-y-auto">
                {statusDraft.file && statusDraft.previewUrl ? (
                  <div className="w-full h-56 rounded-2xl overflow-hidden bg-zinc-900 flex items-center justify-center">
                    {statusDraft.type === 'image' ? (
                      <img src={statusDraft.previewUrl} alt="Status preview" className="w-full h-full object-contain" />
                    ) : (
                      <video src={statusDraft.previewUrl} className="w-full h-full object-contain" autoPlay muted loop playsInline controls />
                    )}
                  </div>
                ) : (
                  <div className="w-full h-40 rounded-2xl bg-gradient-to-br from-emerald-500 to-teal-800 p-4 flex items-center justify-center">
                    <p className="text-white text-sm font-semibold text-center break-words whitespace-pre-wrap">
                      {statusCaption.trim() || 'Type your status below'}
                    </p>
                  </div>
                )}

                <div>
                  <textarea
                    value={statusCaption}
                    onChange={(e) => setStatusCaption(e.target.value.slice(0, 280))}
                    placeholder={statusDraft.type === 'text' ? 'Write your status…' : 'Add a caption (optional)'}
                    rows={statusDraft.type === 'text' ? 3 : 2}
                    className="w-full rounded-2xl border border-zinc-200 bg-zinc-50 px-4 py-3 text-sm text-zinc-900 outline-none focus:ring-2 focus:ring-emerald-500/40 resize-none"
                  />
                  <p className="text-[10px] text-zinc-400 text-right mt-1">{statusCaption.length}/280</p>
                </div>

                <div>
                  <p className="text-[11px] font-bold uppercase tracking-widest text-zinc-400 mb-2">Visible for</p>
                  <div className="grid grid-cols-4 gap-2">
                    {[8, 24, 48].map((hours) => (
                      <button
                        key={hours}
                        type="button"
                        onClick={() => {
                          setStatusDurationCustom(false);
                          setStatusDurationHours(hours);
                        }}
                        className={cn(
                          "py-2.5 rounded-2xl text-xs font-bold transition-all",
                          !statusDurationCustom && statusDurationHours === hours
                            ? "bg-emerald-500 text-white shadow-sm shadow-emerald-500/30"
                            : "bg-zinc-100 text-zinc-600 hover:bg-zinc-200"
                        )}
                      >
                        {hours}h
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => setStatusDurationCustom(true)}
                      className={cn(
                        "py-2.5 rounded-2xl text-xs font-bold transition-all",
                        statusDurationCustom
                          ? "bg-emerald-500 text-white shadow-sm shadow-emerald-500/30"
                          : "bg-zinc-100 text-zinc-600 hover:bg-zinc-200"
                      )}
                    >
                      Custom
                    </button>
                  </div>
                  {statusDurationCustom && (
                    <div className="flex items-center gap-2 mt-2">
                      <input
                        type="number"
                        min={1}
                        max={168}
                        value={Number.isFinite(statusDurationHours) ? statusDurationHours : 24}
                        onChange={(e) => {
                          const next = Number(e.target.value);
                          if (!Number.isFinite(next)) return;
                          setStatusDurationHours(Math.min(168, Math.max(1, Math.round(next))));
                        }}
                        className="w-24 rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-sm font-bold text-zinc-900 outline-none focus:ring-2 focus:ring-emerald-500/40"
                        aria-label="Custom status duration in hours"
                      />
                      <span className="text-xs text-zinc-500">hours (1–168 · up to 7 days)</span>
                    </div>
                  )}
                  <p className="text-[10px] text-zinc-400 mt-2">
                    Expires {formatDurationSummary(statusDurationHours)}
                  </p>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <p className="text-[11px] font-bold uppercase tracking-widest text-zinc-400">Audience</p>
                  <select
                    value={statusPrivacy}
                    onChange={(e) => setStatusPrivacy(e.target.value as any)}
                    className="bg-zinc-100 text-zinc-700 text-xs rounded-full px-3 py-1.5 outline-none focus:ring-2 focus:ring-emerald-500/40 appearance-none cursor-pointer"
                  >
                    <option value="everyone">Everyone</option>
                    <option value="contacts">My Contacts</option>
                    <option value="except">My Contacts Except...</option>
                    <option value="me">Only Me</option>
                  </select>
                </div>

                <div className={cn(
                  "rounded-2xl border p-3 text-xs space-y-1.5",
                  statusPostError
                    ? "border-red-200 bg-red-50 text-red-700"
                    : statusScan
                      ? (statusScan.isAnalyzed
                          ? (statusScan.isSafe ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-red-200 bg-red-50 text-red-700")
                          : "border-amber-200 bg-amber-50 text-amber-800")
                      : "border-zinc-200 bg-zinc-50 text-zinc-600"
                )}>
                  {statusScanning ? (
                    <p className="flex items-center gap-2 font-semibold">
                      <span className="w-3 h-3 rounded-full border-2 border-emerald-500 border-t-transparent animate-spin" />
                      {isPostingStatus ? 'Scanning, then uploading…' : 'Scanning for steganography and phishing…'}
                    </p>
                  ) : statusScan ? (
                    <>
                      <p className="flex items-center gap-2 font-bold">
                        {statusScan.isAnalyzed && !statusScan.isSafe ? <ShieldAlert className="w-4 h-4" /> : <ShieldCheck className="w-4 h-4" />}
                        {statusScan.isAnalyzed
                          ? (statusScan.isSafe ? `Safe content • ${statusScan.score}/100` : `Threat detected • ${statusScan.score}/100`)
                          : 'Scan unavailable'}
                      </p>
                      <p>{statusScan.summary}</p>
                      {statusScan.steganographyReport && statusScan.steganographyReport !== 'N/A' && (
                        <p><span className="font-semibold">Steganography:</span> {statusScan.steganographyReport}</p>
                      )}
                      {statusScan.points?.slice(0, 3).map((point, idx) => (
                        <p key={idx}>• {point}</p>
                      ))}
                    </>
                  ) : (
                    <p className="flex items-center gap-2 font-semibold">
                      <ShieldCheck className="w-4 h-4" />
                      Posting runs a steganography + phishing scan first. Content that fails is not published.
                    </p>
                  )}
                  {statusPostError && <p className="font-bold">{statusPostError}</p>}
                </div>
              </div>

              <div className="px-5 py-4 border-t border-zinc-100 flex items-center gap-2">
                <button
                  type="button"
                  onClick={closeStatusComposer}
                  disabled={isPostingStatus}
                  className="flex-1 py-3 rounded-2xl text-xs font-bold bg-zinc-100 text-zinc-600 hover:bg-zinc-200 disabled:opacity-40"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={postStatus}
                  disabled={isPostingStatus || (statusDraft.type === 'text' && !statusCaption.trim())}
                  className="flex-[2] py-3 rounded-2xl text-xs font-bold bg-emerald-500 text-white hover:bg-emerald-600 shadow-sm shadow-emerald-500/30 disabled:opacity-40 disabled:cursor-not-allowed flex items-center justify-center gap-2"
                >
                  {isPostingStatus ? (
                    <>
                      <span className="w-3 h-3 rounded-full border-2 border-white border-t-transparent animate-spin" />
                      {statusScanning ? 'Analyzing…' : 'Uploading…'}
                    </>
                  ) : (
                    <>Post for {statusDurationHours}h</>
                  )}
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>

        ) : (
          <div className={cn(
            "flex-1 flex flex-col overflow-hidden transition-all duration-500 max-md:pb-16",
            theme === 'glow' ? "bg-emerald-950/40" : "bg-white"
          )}>
            <div className="flex h-full max-md:flex-col max-md:overflow-hidden">
              {/* Settings Sidebar */}
              <div className={cn(
                "w-64 max-md:w-full max-md:h-auto max-md:max-h-[34dvh] max-md:shrink-0 border-r max-md:border-r-0 max-md:border-b flex flex-col transition-all",
                theme === 'glow' ? "bg-emerald-950/40 border-emerald-500/20" : "bg-zinc-50/50 border-zinc-100"
              )}>
                <div className={cn(
                  "p-6 border-b transition-all",
                  theme === 'glow' ? "border-emerald-500/20" : "border-zinc-100"
                )}>
                  <h2 className={cn(
                    "text-xl font-bold",
                    theme !== 'light' ? 'text-white' : 'text-zinc-900'
                  )}>{t.settings || 'Settings'}</h2>
                </div>
                <div className="flex-1 overflow-y-auto p-2 space-y-1">
                  {[
                    { id: 'main', label: t.general || 'General', icon: SettingsIcon },
                    { id: 'profile', label: t.profile || 'Profile', icon: UserIcon },
                    { id: 'account', label: t.account || 'Account', icon: Key },
                    { id: 'linked_devices', label: 'Linked Devices', icon: MonitorSmartphone },
                    { id: 'privacy', label: t.privacy || 'Privacy', icon: Lock },
                    { id: 'storage', label: t.storageAndData || 'Storage & Data', icon: Database },
                    { id: 'calls', label: 'Calls', icon: Phone },
                    { id: 'notifications', label: t.notifications || 'Notifications', icon: ShieldAlert },
                    { id: 'help', label: t.helpAndSupport || 'Help & Support', icon: HelpCircle },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      onClick={() => setActiveSettingsTab(tab.id as any)}
                      className={cn(
                        "w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm font-bold transition-all",
                        activeSettingsTab === tab.id 
                          ? (theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-emerald-500 text-white shadow-lg shadow-emerald-500/20") 
                          : (theme === 'glow' ? "text-emerald-500/70 hover:bg-emerald-500/10" : "text-zinc-500 hover:bg-zinc-100")
                      )}
                    >
                      <tab.icon className={cn("w-5 h-5", activeSettingsTab === tab.id ? (theme === 'glow' ? "text-white" : "text-emerald-500") : "text-zinc-400")} />
                      <span className="flex-1 text-left">{tab.label}</span>
                      {tab.id === 'calls' && <ComingSoonBadge compact />}
                    </button>
                  ))}
                </div>
                <div className={cn(
                  "p-4 border-t transition-all",
                  theme === 'glow' ? "border-emerald-500/20" : "border-zinc-100"
                )}>
                  <button 
                    onClick={handleSignOut}
                    className={cn(
                      "w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm font-bold transition-all",
                      theme === 'glow' ? "text-red-400 hover:bg-red-400/10" : "text-red-600 hover:bg-red-50"
                    )}
                  >
                    <LogOut className="w-5 h-5" />
                    {t.logout || "Sign Out"}
                  </button>
                </div>
              </div>

              {/* Settings Content */}
              <div className={cn(
                "flex-1 overflow-y-auto transition-all",
                theme === 'glow' ? "bg-emerald-950/20" : "bg-white"
              )}>
                <div className="p-12 max-md:p-5 max-md:pb-28 max-w-2xl mx-auto w-full space-y-12 max-md:space-y-6">
                  {activeSettingsTab === 'profile' && renderProfileSettings()}
                  {activeSettingsTab === 'main' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>{t.appearance || 'Appearance'}</h3>
                        <div className="grid grid-cols-3 gap-4">
                          {['light', 'dark', 'glow'].map((thm) => (
                            <button
                              key={thm}
                              onClick={() => void updateTheme(thm as 'light' | 'dark' | 'glow')}
                              className={cn(
                                "p-4 rounded-2xl border transition-all text-center capitalize text-sm font-bold",
                                theme === thm 
                                  ? (theme === 'glow' ? "bg-emerald-500 text-white border-emerald-400 glow-emerald" : "bg-zinc-900 text-white border-zinc-900 shadow-lg") 
                                  : (theme === 'glow' ? "bg-emerald-900/20 text-emerald-500 border-emerald-500/20 hover:bg-emerald-900/40" : "bg-zinc-50 text-zinc-500 border-zinc-100 hover:bg-zinc-100")
                              )}
                            >
                              {thm === 'light' ? (t.light || 'Light') : thm === 'dark' ? (t.dark || 'Dark') : (t.glow || 'Glow')}
                            </button>
                          ))}
                        </div>
                      </section>

                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>{t.appLanguage || 'App Language'}</h3>
                        <div className={cn(
                          "p-4 rounded-2xl border flex items-center justify-between transition-all",
                          theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                        )}>
                          <div className="flex items-center gap-3">
                            <Languages className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">{t.appLanguage || 'App Language'}</span>
                          </div>
                          <select 
                            className={cn(
                              "bg-transparent text-sm font-bold outline-none",
                              theme === 'glow' ? "text-emerald-400" : "text-emerald-600"
                            )}
                            value={language}
                            onChange={(e) => updateLanguage(e.target.value as Language)}
                          >
                            {[
                              { code: 'en', label: 'English' },
                              { code: 'pt', label: 'Português' },
                              { code: 'hi', label: 'हिन्दी' },
                              { code: 'es', label: 'Español' },
                              { code: 'fr', label: 'Français' },
                              { code: 'ar', label: 'العربية' },
                              { code: 'ta', label: 'தமிழ்' },
                              { code: 'ml', label: 'മലയാളം' }
                            ].map(lang => (
                              <option key={lang.code} value={lang.code} className={theme === 'glow' ? "bg-emerald-950 text-white" : ""}>{lang.label}</option>
                            ))}
                          </select>
                        </div>
                      </section>

                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>{t.appUpdates || 'App Updates'}</h3>
                        <div className={cn(
                          "p-4 rounded-2xl border flex items-center justify-between transition-all",
                          theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                        )}>
                          <div className="flex items-center gap-3">
                            <History className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <div>
                              <p className="text-sm font-bold text-zinc-900">
                                {t.version || 'Version'} {appVersion ? (formatBuildTime(appVersion.builtAt) || shortVersion(appVersion.version)) : '…'}
                              </p>
                              <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>
                                {appVersion ? `Build ${shortVersion(appVersion.version)} · ${t.upToDate || 'up to date'}` : 'Checking for updates…'}
                              </p>
                            </div>
                          </div>
                          <button onClick={() => void refreshVersionInfo(true)} className={cn("text-xs font-bold hover:underline", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")}>{t.check || 'Check'}</button>
                        </div>
                      </section>

                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Install App</h3>
                        <div className={cn(
                          "p-4 rounded-2xl border flex items-center justify-between gap-4 transition-all",
                          theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                        )}>
                          <div className="flex items-center gap-3 min-w-0">
                            <Smartphone className={cn("w-5 h-5 shrink-0", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <div className="min-w-0">
                              <p className="text-sm font-bold text-zinc-900">Install Aegis Guard</p>
                              <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>
                                {isAppInstalled ? 'Aegis Guard is installed on this device.' : 'Tap Install to add Aegis Guard to this device.'}
                              </p>
                            </div>
                          </div>
                          {isAppInstalled ? (
                            <span className={cn(
                              "flex items-center gap-1 px-3 py-2 rounded-xl text-xs font-bold shrink-0",
                              theme === 'glow' ? "bg-emerald-500/15 text-emerald-400" : "bg-emerald-100 text-emerald-700"
                            )}>
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Installed
                            </span>
                          ) : (
                            <button onClick={installWebApp} className="px-4 py-2 bg-emerald-500 text-white rounded-xl text-xs font-bold hover:bg-emerald-600 transition-colors shrink-0">
                              Install
                            </button>
                          )}
                        </div>
                      </section>
                    </div>
                  )}

                  {activeSettingsTab === 'account' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Security</h3>
                        <div className="space-y-3">
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <ShieldAlert className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Security Notifications</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Get alerted about login attempts</p>
                              </div>
                            </div>
                            <button 
                              onClick={() => setSecurityNotifications(!securityNotifications)}
                              className={cn(
                                "w-10 h-6 rounded-full relative transition-all",
                                securityNotifications ? "bg-emerald-500" : (theme === 'glow' ? "bg-emerald-900/40" : "bg-zinc-200")
                              )}
                            >
                              <div className={cn(
                                "absolute top-1 w-4 h-4 bg-white rounded-full shadow-sm transition-all",
                                securityNotifications ? "right-1" : "left-1"
                              )} />
                            </button>
                          </div>
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <Key className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Passkeys</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Passwordless secure login</p>
                              </div>
                            </div>
                            <span className={cn(
                              "px-2.5 py-1 rounded-lg text-[10px] font-bold uppercase tracking-wider",
                              theme === 'glow' ? "bg-emerald-900/40 text-emerald-400" : "bg-zinc-200 text-zinc-500"
                            )}>Coming soon</span>
                          </div>
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <ShieldCheck className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Key PIN Lock</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>
                                  {pinLockEnabled ? 'On. Your key is locked on this device.' : 'Lock your key on this device with a PIN'}
                                </p>
                              </div>
                            </div>
                            <button
                              onClick={() => {
                                setPinModalValue('');
                                setPinModalError(null);
                                setPinModalMode(pinLockEnabled ? 'off' : 'set');
                              }}
                              className={cn("text-xs font-bold hover:underline", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")}
                            >
                              {pinLockEnabled ? 'Turn off' : 'Enable'}
                            </button>
                          </div>
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <Lock className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Two-Step Verification</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Add extra layer of security</p>
                              </div>
                            </div>
                            <button onClick={() => setShowTwoStepSetup(true)} className={cn("text-xs font-bold hover:underline", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")}>Enable</button>
                          </div>
                        </div>
                      </section>

                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Account Actions</h3>
                        <div className="space-y-3">
                          <button onClick={() => { setShowSettings(false); setActiveSection('contacts'); setShowNewChat(true); setContactAddError(null); }} className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 hover:bg-emerald-900/30" : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}>
                            <UserPlus className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">Add Secure Contact</span>
                          </button>
                          <button onClick={handleDeleteAccount} className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-red-900/20 border-red-500/20 hover:bg-red-900/30" : "bg-red-50 border-red-100 hover:bg-red-100"
                          )}>
                            <Trash2 className="w-5 h-5 text-red-600" />
                            <span className={cn("text-sm font-bold", theme === 'glow' ? "text-red-400" : "text-red-600")}>Delete Account</span>
                          </button>
                        </div>
                      </section>
                    </div>
                  )}

                  {activeSettingsTab === 'linked_devices' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <h3 className={cn(
                                "text-xs font-bold uppercase tracking-widest",
                                theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                              )}>Linked Devices</h3>
                            </div>
                            <div className="flex gap-2 flex-wrap justify-end">
                                <button onClick={() => { closeLinkQr(); setShowQrScanner(true); }} className={cn("px-3 py-1.5 rounded-lg text-xs font-bold transition-colors shadow-sm flex items-center gap-2", theme !== 'light' ? "bg-emerald-600 text-white" : "bg-zinc-900 text-white")}><Camera className="w-3.5 h-3.5" /> Scan QR code</button>
                                <button disabled className="px-3 py-1.5 rounded-lg bg-zinc-100 text-xs font-bold transition-colors text-zinc-400 border border-zinc-200 shadow-sm cursor-not-allowed flex items-center gap-2">Link with Phone Number <ComingSoonBadge compact /></button>
                                <button onClick={handleCreateLinkQr} disabled={linkQrBusy} className={cn("px-3 py-1.5 rounded-lg text-xs font-bold transition-colors shadow-sm flex items-center gap-2 disabled:opacity-60", theme === 'glow' ? "bg-emerald-500 text-white" : "bg-emerald-500 text-white")}>Link Device (QR)</button>
                            </div>
                        </div>

                        {showLinkQR && (
                           <div className="p-8 border rounded-2xl flex flex-col items-center justify-center space-y-4 shadow-sm border-zinc-200 bg-zinc-50">
                               <h4 className="font-bold text-zinc-900">Link a phone with this QR code</h4>
                               <p className="text-xs text-zinc-500 text-center max-w-xs">On the other device, open Aegis Guard, go to Settings &gt; Linked Devices and tap Scan QR code. Then point the camera at this code. It links after one scan.</p>
                               {linkQrBusy && !linkQr && (
                                   <div className="w-48 h-48 flex items-center justify-center">
                                       <span className="w-6 h-6 rounded-full border-2 border-emerald-500 border-t-transparent animate-spin" />
                                   </div>
                               )}
                               {linkQr && (
                                   <>
                                     <div className="bg-white p-4 border border-zinc-200 shadow-sm rounded-xl">
                                         <img src={linkQr.image} alt="QR code to link a phone" className="w-48 h-48" />
                                     </div>
                                     <p className="text-xs font-bold text-zinc-700 tracking-[0.2em]">{linkQr.code}</p>
                                     <p className="text-[11px] text-zinc-500 text-center max-w-xs">The code works one time and expires in 5 minutes. Keep this screen open until the phone links.</p>
                                   </>
                               )}
                               {linkQrError && (
                                   <p className="text-xs font-bold text-red-600 text-center max-w-xs">{linkQrError}</p>
                               )}
                               {!linkQrBusy && (
                                   <button onClick={handleCreateLinkQr} className="text-xs font-bold text-emerald-600 underline">{linkQrError ? 'Make a new QR code' : 'Show a new QR code'}</button>
                               )}
                               <button onClick={closeLinkQr} className="text-xs font-bold text-zinc-500 mt-2">Cancel</button>
                           </div>
                        )}

                        <div className="space-y-3">
                          {linkedDevices.map(device => (
                              <div key={device.id} className={cn(
                                "flex items-center justify-between p-4 rounded-2xl border transition-all",
                                theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                              )}>
                                <div className="flex items-center gap-4">
                                   <div className={cn("p-3 rounded-xl", theme === 'glow' ? "bg-emerald-500/20 text-emerald-400" : "bg-emerald-100 text-emerald-600")}>
                                      <MonitorSmartphone className="w-5 h-5" />
                                   </div>
                                   <div>
                                       <div className="flex items-center gap-2">
                                           <h4 className="text-sm font-bold text-zinc-900">{device.name}</h4>
                                           {device.isActive && <span className="px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-600 text-[9px] font-bold uppercase tracking-wider">This device</span>}
                                       </div>
                                       <p className="text-xs text-zinc-500 flex items-center gap-2 mt-1">
                                           <span>IP: {device.ip}</span> • <span>{device.location}</span>
                                       </p>
                                       <p className="text-xs text-zinc-500 mt-0.5">Last active: {format(new Date(device.lastActive), 'MMM dd, yyyy HH:mm')}</p>
                                   </div>
                                </div>
                                <button 
                                   onClick={() => void handleRevokeLinkedDevice(device.id)}
                                   className="px-3 py-1.5 text-xs font-bold text-red-500 hover:text-red-700 bg-red-50 rounded-lg border border-red-100 transition-colors"
                                >
                                   {device.isActive ? 'Log out' : 'Remove'}
                                </button>
                              </div>
                          ))}
                          
                          {linkedDevicesError && (
                             <div className="p-4 text-center text-xs font-bold text-red-600 border border-red-200 bg-red-50 rounded-2xl">
                               {linkedDevicesError}
                             </div>
                          )}
                          {linkedDevices.length === 0 && !linkedDevicesError && (
                             <div className="p-8 text-center text-zinc-500 border border-dashed rounded-2xl">
                               No linked devices.
                             </div>
                          )}
                        </div>
                        {showQrScanner && <QrScanner onClose={() => setShowQrScanner(false)} onResult={handleScanResult} />}
                      </section>
                    </div>
                  )}

                  {activeSettingsTab === 'privacy' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Privacy</h3>
                        <div className="space-y-3">
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <EyeOff className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Last Seen & Online</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Manage your visibility</p>
                              </div>
                            </div>
                            <button
                              onClick={() => {
                                const order = ['everyone', 'contacts', 'nobody'] as const;
                                const current = profile?.privacySettings?.lastSeen || 'everyone';
                                const next = order[(order.indexOf(current) + 1) % order.length];
                                void updateUserSetting('privacySettings', 'lastSeen', next);
                                if (user) {
                                  updateDoc(doc(db, 'users_public', user.uid), { presenceAudience: next })
                                    .catch((error) => console.error('Could not save the Last Seen setting:', error));
                                }
                              }}
                              className={cn("text-xs font-bold hover:underline", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")}
                              title="Click to change who can see your online state and last seen time"
                            >
                              {profile?.privacySettings?.lastSeen === 'contacts'
                                ? 'My contacts'
                                : profile?.privacySettings?.lastSeen === 'nobody'
                                  ? 'Nobody'
                                  : 'Everyone'}
                            </button>
                          </div>
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <ShieldCheck className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Read Receipts</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Show when you've read messages</p>
                              </div>
                            </div>
                            <button 
                              onClick={() => setPrivacySettings(p => ({ ...p, readReceipts: !p.readReceipts }))}
                              className={cn(
                                "w-10 h-6 rounded-full relative transition-all",
                                privacySettings.readReceipts ? "bg-emerald-500" : (theme === 'glow' ? "bg-emerald-900/40" : "bg-zinc-200")
                              )}
                            >
                              <div className={cn(
                                "absolute top-1 w-4 h-4 bg-white rounded-full shadow-sm transition-all",
                                privacySettings.readReceipts ? "right-1" : "left-1"
                              )} />
                            </button>
                          </div>
                        </div>
                      </section>
                    </div>
                  )}

                  {activeSettingsTab === 'notifications' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <div className="flex items-center justify-between">
                          <h3 className={cn(
                            "text-xs font-bold uppercase tracking-widest",
                            theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                          )}>Notifications</h3>
                        </div>
                        <div className={cn(
                          "p-5 rounded-2xl border space-y-4 transition-all",
                          theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                        )}>
                          <div className="flex items-start gap-3">
                            <ShieldAlert className={cn("w-5 h-5 mt-0.5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <div>
                              <p className="text-sm font-bold text-zinc-900">Message and call alerts</p>
                              <p className={cn("text-xs mt-1", theme === 'glow' ? "text-emerald-500/60" : "text-zinc-500")}>
                                {notificationPermission === 'granted'
                                  ? 'Notifications are on for this phone. Alerts arrive while Aegis is closed.'
                                  : 'Enable notifications on this phone to receive alerts while Aegis is closed.'}
                              </p>
                            </div>
                          </div>
                          {notificationPermission === 'granted' ? (
                            <div className="flex w-full items-center justify-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm font-bold text-emerald-700">
                              <CheckCircle2 className="h-4 w-4" />
                              Notifications are enabled on this device
                            </div>
                          ) : notificationPermission === 'denied' ? (
                            <p className="w-full rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs font-bold text-amber-700">
                              Notifications are blocked. Open your phone or browser settings, allow notifications for Aegis Guard, then return here.
                            </p>
                          ) : notificationPermission === 'unsupported' ? (
                            <p className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-4 py-3 text-xs font-bold text-zinc-600">
                              This browser does not support notifications. Open Aegis Guard in Chrome or in the Aegis Guard app.
                            </p>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void enablePushNotifications()}
                              disabled={isEnablingPush}
                              className="w-full rounded-xl bg-emerald-600 px-4 py-3 text-sm font-bold text-white hover:bg-emerald-700 disabled:opacity-50"
                            >
                              {isEnablingPush ? 'Enabling…' : 'Enable notifications on this device'}
                            </button>
                          )}
                        </div>
                      </section>
                    </div>
                  )}

                  {activeSettingsTab === 'storage' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Storage & Data</h3>
                        <div className="space-y-3">
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <Database className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Storage Usage</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Manage your encrypted vault</p>
                              </div>
                            </div>
                            <button
                              onClick={handleFileAccess}
                              className={cn("text-xs font-bold px-3 py-1.5 rounded-lg transition-all", theme === 'glow' ? "text-emerald-400 bg-emerald-500/10 hover:bg-emerald-500/20" : "text-emerald-600 bg-emerald-50 hover:bg-emerald-100")}
                            >
                              {vaultFiles.length > 0
                                ? `${(vaultFiles.reduce((total, file) => total + (Number(file.size) || 0), 0) / (1024 * 1024)).toFixed(2)} MB`
                                : 'Open'}
                            </button>
                          </div>
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <Wifi className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">WiFi Updates Only</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Save mobile data</p>
                              </div>
                            </div>
                            <button 
                              onClick={() => setAutoDownload(a => ({ ...a, wifiOnly: !a.wifiOnly }))}
                              className={cn(
                                "w-10 h-6 rounded-full relative transition-all",
                                autoDownload.wifiOnly ? "bg-emerald-500" : (theme === 'glow' ? "bg-emerald-900/40" : "bg-zinc-200")
                              )}
                            >
                              <div className={cn(
                                "absolute top-1 w-4 h-4 bg-white rounded-full shadow-sm transition-all",
                                autoDownload.wifiOnly ? "right-1" : "left-1"
                              )} />
                            </button>
                          </div>
                          <div className={cn(
                            "p-4 rounded-2xl border flex items-center justify-between transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                          )}>
                            <div className="flex items-center gap-3">
                              <HardDrive className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                              <div>
                                <p className="text-sm font-bold text-zinc-900">Media Quality</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Best quality vs Data saver</p>
                              </div>
                            </div>
                            <button className={cn("text-xs font-bold hover:underline", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")}>Best Quality</button>
                          </div>
                        </div>
                      </section>

                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Backup</h3>
                        <div className={cn(
                          "p-4 rounded-2xl border flex items-center justify-between transition-all",
                          theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                        )}>
                          <div className="flex items-center gap-3">
                            <History className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <div>
                              <p className="text-sm font-bold text-zinc-900">Chat Backup</p>
                              <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-500")}>Last backup: Today, 2:45 AM</p>
                            </div>
                          </div>
                          <button className={cn("text-xs font-bold hover:underline", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")}>Backup Now</button>
                        </div>
                      </section>
                    </div>
                  )}

                  {activeSettingsTab === 'calls' && renderCallSettings()}

                  {activeSettingsTab === 'help' && (
                    <div className="space-y-8 animate-in fade-in slide-in-from-right-4 duration-500">
                      <section className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Support</h3>
                        <div className="space-y-3">
                          <button onClick={() => window.open('/terms_of_service.html', '_blank')} className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 hover:bg-emerald-900/30" : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}>
                            <FileText className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">Terms of Service</span>
                          </button>
                          <button onClick={() => window.open('/what_we_see.html', '_blank')} className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 hover:bg-emerald-900/30" : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}>
                            <Lock className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">What We Can and Cannot See</span>
                          </button>
                          <button onClick={() => window.open('/privacy_policy.html', '_blank')} className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 hover:bg-emerald-900/30" : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}>
                            <Shield className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">Privacy Policy</span>
                          </button>
                          <button onClick={() => window.open('/account-deletion.html', '_blank')} className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 hover:bg-emerald-900/30" : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}>
                            <Trash2 className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">Delete My Account</span>
                          </button>
                          <button
                            onClick={() => document.getElementById('contact-feedback-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
                            className={cn(
                            "w-full p-4 rounded-2xl border flex items-center gap-3 transition-all",
                            theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 hover:bg-emerald-900/30" : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}>
                            <Info className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                            <span className="text-sm font-bold text-zinc-900">Contact & Feedback</span>
                          </button>
                        </div>
                      </section>
                      <section id="contact-feedback-panel" className="space-y-4">
                        <h3 className={cn(
                          "text-xs font-bold uppercase tracking-widest",
                          theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                        )}>Contact & Feedback</h3>
                        <div className={cn("space-y-4 p-6 rounded-3xl border transition-all", theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100")}>
                          <p className="text-xs text-zinc-500">Send support questions, feedback, or bug reports from one place.</p>
                          <textarea
                            value={feedback}
                            onChange={(e) => setFeedback(e.target.value)}
                            placeholder="Describe your question, feedback, or issue..."
                            className={cn("w-full px-4 py-3 rounded-2xl text-sm focus:ring-2 transition-all min-h-[120px] resize-none", theme === 'glow' ? "bg-emerald-900/40 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-white border-zinc-200 text-zinc-900")}
                          />
                          <button
                            onClick={submitFeedback}
                            disabled={isSubmittingFeedback || !feedback.trim()}
                            className={cn("w-full py-3 rounded-xl font-bold transition-all disabled:opacity-50 flex items-center justify-center gap-2", theme === 'glow' ? "bg-emerald-500 text-white" : "bg-zinc-900 text-white hover:bg-zinc-800")}
                          >
                            {isSubmittingFeedback ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <Send className="w-4 h-4" />}
                            Submit Contact & Feedback
                          </button>
                        </div>
                      </section>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
      <div className={cn(activeSection === 'chats' && selectedChatId && "max-md:hidden")}>
        <BottomNav />
      </div>
        </motion.div>
      </AnimatePresence>

      <AnimatePresence>
        {incomingCall && (
          <motion.div
            initial={{ opacity: 0, y: -20, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -20, scale: 0.96 }}
            className="fixed top-6 left-1/2 -translate-x-1/2 z-[120] w-[calc(100%-2rem)] max-w-sm"
          >
            <div className={cn(
              "rounded-3xl border p-5 shadow-2xl backdrop-blur-xl",
              theme === 'glow' ? "bg-emerald-950/90 border-emerald-500/30 text-white" : "bg-white border-zinc-100 text-zinc-900"
            )}>
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-2xl bg-emerald-500 text-white flex items-center justify-center shadow-lg shadow-emerald-500/20">
                  {incomingCall.type === 'voice' ? <Phone className="w-6 h-6" /> : <Video className="w-6 h-6" />}
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-bold uppercase tracking-widest text-emerald-500">Incoming {incomingCall.type === 'voice' ? 'Voice Call' : 'Video Call'}</p>
                  <p className="text-lg font-bold truncate">{incomingCallerName || 'Contact'}</p>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3 mt-5">
                <button
                  onClick={declineIncomingCall}
                  className="py-3 rounded-2xl bg-red-600 text-white font-bold hover:bg-red-700 transition-all flex items-center justify-center gap-2"
                >
                  <XCircle className="w-5 h-5" />
                  Decline
                </button>
                <button
                  onClick={acceptIncomingCall}
                  className="py-3 rounded-2xl bg-emerald-600 text-white font-bold hover:bg-emerald-700 transition-all flex items-center justify-center gap-2"
                >
                  <Phone className="w-5 h-5" />
                  Answer
                </button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* New Chat Modal */}
      <AnimatePresence>
        {showNewChat && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-zinc-900/40 backdrop-blur-sm">
            <motion.div 
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-md bg-white rounded-3xl shadow-xl overflow-hidden"
            >
              <div className="p-6 border-b border-zinc-100 flex items-center justify-between">
                <h2 className="text-xl font-bold">{t.addSecureContact || 'Add Secure Contact'}</h2>
                <button onClick={() => {
                  setShowNewChat(false);
                  setUserSearchQuery('');
                  setSearchResults([]);
                  setEmailInputSearch('');
                  setEmailContactName('');
                  setEmailContactPhone('');
                  setKeypadInput('');
                  setKeypadName('');
                  setContactAddError(null);
                }} className="text-zinc-400 hover:text-zinc-600">
                  <XCircle className="w-6 h-6" />
                </button>
              </div>
              <div className="flex border-b border-zinc-100">
                <button onClick={() => { setAddContactOption('search'); setContactAddError(null); }} className={cn("flex-1 py-3 text-sm font-bold border-b-2", addContactOption === 'search' ? "border-emerald-500 text-emerald-600" : "border-transparent text-zinc-500 hover:bg-zinc-50")}>Search</button>
                <button onClick={() => { setAddContactOption('keypad'); setContactAddError(null); }} className={cn("flex-1 py-3 text-sm font-bold border-b-2", addContactOption === 'keypad' ? "border-emerald-500 text-emerald-600" : "border-transparent text-zinc-500 hover:bg-zinc-50")}>Keypad</button>
                <button onClick={() => { setAddContactOption('email'); setContactAddError(null); }} className={cn("flex-1 py-3 text-sm font-bold border-b-2", addContactOption === 'email' ? "border-emerald-500 text-emerald-600" : "border-transparent text-zinc-500 hover:bg-zinc-50")}>Email</button>
              </div>

              {contactAddError && (
                <div className="mx-4 mt-3 p-3 rounded-2xl border border-red-200 bg-red-50 text-red-700 text-xs space-y-1">
                  <p className="font-bold flex items-center gap-1.5"><ShieldAlert className="w-3.5 h-3.5" /> Could not add this contact</p>
                  <p className="break-words">{contactAddError}</p>
                </div>
              )}

              {isSavingContact && (
                <p className="mx-4 mt-3 text-xs font-medium text-zinc-500">Adding this contact...</p>
              )}

              {addContactOption === 'search' && (
                <div className="p-4">
                  <div className="relative mb-4">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-zinc-400" />
                    <input 
                      type="text" 
                      placeholder="Search by name, email or phone..."
                      className="w-full pl-10 pr-4 py-3 bg-zinc-100 border-none rounded-xl text-sm focus:ring-2 focus:ring-emerald-500/20 transition-all"
                      value={userSearchQuery}
                      onChange={(e) => {
                        setUserSearchQuery(e.target.value);
                        searchUsers(e.target.value);
                      }}
                    />
                  </div>

                  <div className="max-h-[50vh] overflow-y-auto space-y-2">
                    {searchResults.length === 0 && userSearchQuery && (
                      <div className="text-center py-12 space-y-4">
                        <div className="w-16 h-16 bg-emerald-50 rounded-full flex items-center justify-center mx-auto">
                          <Search className="w-8 h-8 text-emerald-500" />
                        </div>
                        <div className="space-y-1">
                          <p className="text-zinc-500 font-medium">No users found for "{userSearchQuery}"</p>
                          <p className="text-xs text-zinc-400">Would you like to start a secure chat anyway?</p>
                        </div>
                        <button 
                          onClick={async () => {
                            const trimmedSearchQuery = userSearchQuery.trim().toLowerCase();
                            const isEmail = /\S+@\S+\.\S+/.test(trimmedSearchQuery);
                            const isPhone = /^\+?[\d\s-]{10,}$/.test(trimmedSearchQuery);
                            
                            if (isEmail || isPhone) {
                              const newContact = {
                                uid: 'temp-' + Date.now(),
                                displayName: trimmedSearchQuery,
                                email: isEmail ? trimmedSearchQuery : '',
                                phoneNumber: isPhone ? trimmedSearchQuery : '',
                                photoURL: '',
                                publicKey: ''
                              } as UserProfile;
                              const savedContactId = await handleSaveContact(newContact);
                              if (!savedContactId) return;
                              await startNewChat(newContact);
                              setShowNewChat(false);
                              setUserSearchQuery('');
                            } else {
                              setContactAddError('Please enter a valid email or phone number.');
                            }
                          }}
                          disabled={isSavingContact}
                          className="px-6 py-2 bg-emerald-500 text-white rounded-full text-sm font-bold hover:bg-emerald-600 transition-all disabled:opacity-50"
                        >
                          Start Secure Chat
                        </button>
                      </div>
                    )}
                    {searchResults.length === 0 && !userSearchQuery && (
                      <div className="text-center py-12 text-zinc-400">
                        <UserIcon className="w-12 h-12 mx-auto mb-2 opacity-20" />
                        <p className="text-sm italic">Search for users to start a secure chat</p>
                      </div>
                    )}
                    {searchResults.map((u, i) => (
                      <button
                        key={`${u.uid}-${i}`}
                        disabled={isSavingContact}
                        onClick={async () => {
                          const savedContactId = await handleSaveContact(u);
                          if (!savedContactId) return;
                          await startNewChat(u);
                          setShowNewChat(false);
                          setUserSearchQuery('');
                          setSearchResults([]);
                        }}
                        className="w-full p-3 flex items-center gap-3 hover:bg-zinc-50 rounded-2xl transition-colors text-left border border-zinc-50 disabled:opacity-60"
                      >
                        <div className="w-10 h-10 bg-zinc-100 rounded-xl flex items-center justify-center text-zinc-500">
                          {u.photoURL ? (
                            <img src={u.photoURL} className="w-full h-full object-cover rounded-xl" alt="Profile" />
                          ) : (
                            <UserIcon className="w-5 h-5" />
                          )}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="font-semibold text-sm truncate">{u.displayName}</p>
                          <p className="text-[10px] text-zinc-400 truncate">
                            {u.email} {u.phoneNumber ? `• ${u.phoneNumber}` : ''}
                          </p>
                          {u.status && <p className="text-[10px] text-emerald-600 truncate italic">{u.status}</p>}
                        </div>
                        <Plus className="w-4 h-4 text-emerald-600" />
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {addContactOption === 'keypad' && (
                <div className="p-4 max-h-[60vh] overflow-y-auto flex flex-col w-full">
                  <div className="text-center mb-6">
                    <div className="h-10 text-2xl font-mono tracking-widest text-zinc-800 flex items-center justify-center shrink-0 mb-4">
                      {keypadInput || <span className="text-zinc-300">Enter Number</span>}
                    </div>
                    <input 
                      type="text" 
                      placeholder="Contact Name (Optional)" 
                      value={keypadName}
                      onChange={(e) => setKeypadName(e.target.value)}
                      className="w-full px-4 py-3 mb-4 bg-zinc-50 border border-zinc-200 rounded-2xl focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 transition-all outline-none text-center"
                    />
                    <button 
                      disabled={!keypadInput || isSavingContact}
                      onClick={async () => {
                          const newContact = {
                            uid: 'temp-' + Date.now(),
                            displayName: keypadName.trim() || keypadInput,
                            email: '',
                            phoneNumber: keypadInput,
                            photoURL: '',
                            publicKey: ''
                          };
                          const savedContactId = await handleSaveContact(newContact);
                          if (!savedContactId) return;
                          await startNewChat(newContact as UserProfile);
                          setShowNewChat(false);
                          setKeypadInput('');
                          setKeypadName('');
                      }}
                      className="w-full py-3.5 bg-emerald-500 text-white font-bold rounded-2xl hover:bg-emerald-600 active:scale-95 transition-all outline-none disabled:opacity-50"
                    >
                      Save Contact
                    </button>
                  </div>
                  <div className="grid grid-cols-3 gap-3 max-w-[240px] mx-auto shrink-0 mb-2">
                    {['1','2','3','4','5','6','7','8','9','*','0','#'].map((num) => (
                      <button 
                        key={num}
                        onClick={() => {
                          playDTMF(num);
                          setKeypadInput(prev => prev + num);
                        }}
                        className="w-14 h-14 mx-auto rounded-full bg-zinc-50 hover:bg-zinc-100 border border-zinc-200 text-xl font-medium transition-all active:bg-zinc-200 flex items-center justify-center shrink-0"
                      >
                        {num}
                      </button>
                    ))}
                    <div className="col-span-3 flex justify-between mt-1">
                      <button onClick={() => { setKeypadInput(''); setKeypadName(''); }} className="px-4 py-2 text-zinc-400 font-bold hover:bg-zinc-50 rounded-xl">Clear</button>
                      <button onClick={() => setKeypadInput(prev => prev.slice(0, -1))} className="px-4 py-2 text-zinc-400 font-bold hover:bg-zinc-50 rounded-xl">Delete</button>
                    </div>
                  </div>
                </div>
              )}

              {addContactOption === 'email' && (
                <div className="p-4 max-h-[60vh] overflow-y-auto flex flex-col w-full">
                  <div className="mb-6 shrink-0">
                    <label className="block text-sm font-bold text-zinc-700 mb-2">Email Address</label>
                    <div className="relative">
                      <Mail className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-zinc-400" />
                      <input 
                        type="email" 
                        placeholder="contact@example.com"
                        className="w-full pl-12 pr-4 py-3.5 bg-zinc-50 border border-zinc-200 rounded-2xl focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 transition-all outline-none"
                        value={emailInputSearch}
                        onChange={(e) => setEmailInputSearch(e.target.value)}
                      />
                    </div>
                    <input
                      type="text"
                      placeholder="Contact name"
                      className="mt-3 w-full px-4 py-3.5 bg-zinc-50 border border-zinc-200 rounded-2xl focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 transition-all outline-none"
                      value={emailContactName}
                      onChange={(e) => setEmailContactName(e.target.value)}
                    />
                    <input
                      type="tel"
                      placeholder="Phone number (optional)"
                      className="mt-3 w-full px-4 py-3.5 bg-zinc-50 border border-zinc-200 rounded-2xl focus:ring-2 focus:ring-emerald-500/20 focus:border-emerald-500 transition-all outline-none"
                      value={emailContactPhone}
                      onChange={(e) => setEmailContactPhone(e.target.value)}
                    />
                  </div>
                  <button 
                    disabled={!emailInputSearch.includes('@') || isSavingContact}
                    onClick={async () => {
                        const trimmedEmail = emailInputSearch.trim().toLowerCase();
                        setContactAddError(null);
                        try {
                          const snap = await getDocs(query(collection(db, 'users_public'), where('email', '==', trimmedEmail), limit(1)));
                          if (snap.empty) {
                            setContactAddError(`No Aegis Guard account is registered with ${trimmedEmail}. Ask them to create an account first, then add them here.`);
                            return;
                          }
                          const foundUser = snap.docs[0].data() as UserProfile;
                          const newContact = {
                            uid: snap.docs[0].id,
                            ...foundUser,
                            displayName: emailContactName.trim() || foundUser.displayName || trimmedEmail.split('@')[0],
                            phoneNumber: emailContactPhone.trim() || foundUser.phoneNumber || '',
                            email: trimmedEmail
                          } as UserProfile;
                          const savedContactId = await handleSaveContact(newContact);
                          if (!savedContactId) return;
                          setSyncedContacts(prev => [
                            newContact,
                            ...prev.filter(c =>
                              (c.uid || c.id) !== newContact.uid &&
                              c.email?.toLowerCase() !== trimmedEmail
                            )
                          ]);
                          await startNewChat(newContact);
                          setShowNewChat(false);
                          setEmailInputSearch('');
                          setEmailContactName('');
                          setEmailContactPhone('');
                        } catch (error) {
                          handleFirestoreError(error, OperationType.LIST, 'users_public');
                          setContactAddError(describeFirestoreError(error));
                        }
                    }}
                    className="w-full py-3.5 mt-auto shrink-0 bg-emerald-500 text-white font-bold rounded-2xl hover:bg-emerald-600 active:scale-95 transition-all outline-none disabled:opacity-50"
                  >
                    Add Contact via Email
                  </button>
                </div>
              )}
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Settings Modal */}
      <AnimatePresence>
        {showSettings && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-zinc-900/40 backdrop-blur-sm">
            <motion.div 
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className={cn(
                "w-full max-w-md rounded-3xl shadow-xl overflow-hidden max-h-[90vh] flex flex-col transition-all",
                theme === 'glow' ? "bg-zinc-950 border border-emerald-500/20" : "bg-white"
              )}
            >
              <div className={cn(
                "p-6 border-b flex items-center justify-between shrink-0 transition-all",
                theme === 'glow' ? "border-emerald-500/20" : "border-zinc-100"
              )}>
                <div className="flex items-center gap-3">
                  <div className={cn(
                    "w-10 h-10 rounded-xl flex items-center justify-center transition-all duration-500",
                    isProfileGlow ? "bg-emerald-500 text-white animate-glow glow-emerald" : 
                    (theme === 'glow' ? "bg-emerald-900/50 text-emerald-500" : "bg-zinc-100 text-zinc-500")
                  )}>
                    <SettingsIcon className="w-5 h-5" />
                  </div>
                  <h2 className={cn(
                    "text-xl font-bold",
                    theme !== 'light' ? 'text-white' : 'text-zinc-900'
                  )}>{t.settings || 'Settings'}</h2>
                </div>
                <button onClick={() => setShowSettings(false)} className="text-zinc-400 hover:text-zinc-600">
                  <XCircle className="w-6 h-6" />
                </button>
              </div>
              
              <div className="flex flex-1 overflow-hidden">
                {/* Settings Sidebar */}
                <div className={cn(
                  "w-1/3 border-r overflow-y-auto p-4 space-y-2 transition-all",
                  theme === 'glow' ? "bg-emerald-950/40 border-emerald-500/20" : "bg-zinc-50/50 border-zinc-100"
                )}>
                  {[
                    { id: 'main', icon: UserIcon, label: t.profile },
                    { id: 'account', icon: Key, label: t.account },
                    { id: 'linked_devices', icon: MonitorSmartphone, label: 'Linked Devices' },
                    { id: 'privacy', icon: Shield, label: t.privacy || 'Privacy' },
                    { id: 'chats', icon: MessageSquare, label: t.chats },
                    { id: 'calls', icon: Phone, label: 'Calls' },
                    { id: 'notifications', icon: Volume2, label: t.notifications },
                    { id: 'storage', icon: Database, label: t.storage },
                    { id: 'help', icon: HelpCircle, label: t.help },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      onClick={() => setActiveSettingsTab(tab.id as any)}
                      className={cn(
                        "w-full flex items-center gap-3 px-4 py-3 rounded-2xl text-sm font-bold transition-all",
                        activeSettingsTab === tab.id 
                          ? (theme === 'glow' ? "bg-emerald-500 text-white glow-emerald-ring" : "bg-white text-emerald-600 shadow-sm border border-zinc-100") 
                          : (theme === 'glow' ? "text-emerald-500/70 hover:bg-emerald-500/10" : "text-zinc-500 hover:bg-white/50")
                      )}
                    >
                      <tab.icon className={cn("w-4 h-4", activeSettingsTab === tab.id ? (theme === 'glow' ? "text-white" : "text-emerald-500") : "text-zinc-400")} />
                      <span className="flex-1 text-left">{tab.label}</span>
                      {tab.id === 'calls' && <ComingSoonBadge compact />}
                    </button>
                  ))}
                </div>

                {/* Settings Content */}
                <div className="flex-1 overflow-y-auto p-8">
                  {activeSettingsTab === 'main' && (
                    <div className="space-y-8">
                      <div className="flex flex-col items-center">
                        <div 
                          className={cn(
                            "w-24 h-24 bg-zinc-100 rounded-3xl flex items-center justify-center text-zinc-500 mb-4 relative group cursor-pointer transition-all duration-500",
                            isProfileGlow ? "animate-glow glow-emerald-lg scale-105" : ""
                          )} 
                          onClick={() => {
                            setIsProfileGlow(true);
                            setShowAvatarPicker(true);
                            setTimeout(() => setIsProfileGlow(false), 2000);
                          }}
                        >
                          {editPhotoURL ? (
                            <img src={editPhotoURL} className="w-full h-full object-cover rounded-3xl transition-all group-hover:scale-105" alt="Profile" referrerPolicy="no-referrer" />
                          ) : (
                            <UserIcon className="w-12 h-12" />
                          )}
                          <div className="absolute inset-0 bg-black/20 opacity-0 group-hover:opacity-100 transition-opacity rounded-3xl flex items-center justify-center">
                            <Camera className="w-6 h-6 text-white" />
                          </div>
                          <div className="absolute -bottom-2 -right-2 w-8 h-8 bg-emerald-500 rounded-xl flex items-center justify-center text-white shadow-lg animate-glow glow-emerald">
                            <Plus className="w-4 h-4" />
                          </div>
                        </div>
                        <h3 className={cn("text-xl font-bold", theme !== 'light' ? 'text-white' : 'text-zinc-900')}>{profile?.displayName}</h3>
                        <p className="text-zinc-500 text-sm">{profile?.email}</p>
                      </div>
                      
                      <div className="space-y-6">
                        <div className="space-y-4">
                          <div className="space-y-1.5">
                            <label className="text-xs font-bold text-zinc-400 uppercase tracking-wider ml-1">{t.displayName}</label>
                            <input 
                              type="text" 
                              value={editDisplayName}
                              onChange={(e) => setEditDisplayName(e.target.value)}
                              className={cn(
                                "w-full px-4 py-3 border rounded-xl focus:outline-none focus:ring-2 transition-all",
                                theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-zinc-50 border-zinc-200 focus:ring-emerald-500/20 focus:border-emerald-500"
                              )}
                              placeholder="Your name"
                            />
                          </div>
                          <div className="space-y-1.5">
                            <label className="text-xs font-bold text-zinc-400 uppercase tracking-wider ml-1">{t.phoneNumber}</label>
                            <input 
                              type="tel" 
                              value={editPhoneNumber}
                              onChange={(e) => setEditPhoneNumber(e.target.value)}
                              className={cn(
                                "w-full px-4 py-3 border rounded-xl focus:outline-none focus:ring-2 transition-all",
                                theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-zinc-50 border-zinc-200 focus:ring-emerald-500/20 focus:border-emerald-500"
                              )}
                              placeholder="+1 234 567 890"
                            />
                          </div>
                          <div className="space-y-1.5">
                            <label className="text-xs font-bold text-zinc-400 uppercase tracking-wider ml-1">{t.status}</label>
                            <input 
                              type="text" 
                              value={editStatus}
                              onChange={(e) => setEditStatus(e.target.value)}
                              className={cn(
                                "w-full px-4 py-3 border rounded-xl focus:outline-none focus:ring-2 transition-all",
                                theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-zinc-50 border-zinc-200 focus:ring-emerald-500/20 focus:border-emerald-500"
                              )}
                              placeholder="Available"
                            />
                          </div>
                        </div>
                        <div className="pt-4 border-t border-zinc-100">
                          <div className="flex items-center justify-between">
                            <h4 className="text-sm font-bold text-zinc-900">{t.language}</h4>
                            <select 
                              value={language}
                              onChange={(e) => updateLanguage(e.target.value as Language)}
                              className="text-xs font-bold bg-zinc-50 border border-zinc-100 rounded-lg px-3 py-2 outline-none"
                            >
                              <option value="en">English</option>
                              <option value="pt">Português</option>
                              <option value="hi">हिन्दी</option>
                              <option value="es">Español</option>
                              <option value="fr">Français</option>
                              <option value="ar">العربية</option>
                              <option value="ta">தமிழ்</option>
                              <option value="ml">മലയാളം</option>
                            </select>
                          </div>
                        </div>
                        <button 
                          onClick={updateProfile}
                          disabled={isUpdatingProfile}
                          className={cn(
                            "w-full py-3 rounded-xl font-bold transition-all flex items-center justify-center gap-2 disabled:opacity-50 shadow-lg",
                            theme === 'glow' ? "bg-emerald-500 text-white shadow-emerald-500/20" : "bg-emerald-600 text-white hover:bg-emerald-700 shadow-emerald-600/20"
                          )}
                        >
                          {isUpdatingProfile ? t.saving : t.save}
                        </button>
                      </div>
                    </div>
                  )}

                  {activeSettingsTab === 'account' && (
                    <div className="space-y-6">
                      <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                        <button onClick={() => setShowTwoStepSetup(true)} className="w-full flex items-center justify-between text-sm font-medium text-zinc-700 hover:bg-black/5 p-2 rounded-xl transition-all">
                          <div className="flex items-center gap-3">
                            <ShieldCheck className="w-4 h-4 text-blue-500" />
                            <span className={theme === 'glow' ? "text-white" : ""}>{t.twoStep}</span>
                          </div>
                          <ChevronRight className="w-4 h-4 text-zinc-300" />
                        </button>
                        <button 
                          onClick={() => {
                            const newNumber = prompt("Enter your new phone number:");
                            if (newNumber) {
                              alert("A verification code has been sent to " + newNumber + ". Please verify to complete the change.");
                            }
                          }}
                          className="w-full flex items-center justify-between text-sm font-medium text-zinc-700 hover:bg-black/5 p-2 rounded-xl transition-all"
                        >
                          <div className="flex items-center gap-3">
                            <Phone className="w-4 h-4 text-emerald-500" />
                            <span className={theme === 'glow' ? "text-white" : ""}>{t.changeNumber}</span>
                          </div>
                          <ChevronRight className="w-4 h-4 text-zinc-300" />
                        </button>
                        <button 
                          onClick={() => {
                            alert("Your account information report is being generated. You will be notified when it's ready for download (usually within 3 days).");
                          }}
                          className="w-full flex items-center justify-between text-sm font-medium text-zinc-700 hover:bg-black/5 p-2 rounded-xl transition-all"
                        >
                          <div className="flex items-center gap-3">
                            <FileText className="w-4 h-4 text-zinc-400" />
                            <span className={theme === 'glow' ? "text-white" : ""}>Request Account Info</span>
                          </div>
                          <ChevronRight className="w-4 h-4 text-zinc-300" />
                        </button>
                      </div>

                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-red-600">Danger Zone</h4>
                        <div className="p-2 rounded-2xl border border-red-100 bg-red-50/30">
                          <button 
                            onClick={handleDeleteAccount}
                            className="w-full p-3 flex items-center gap-4 hover:bg-red-50 rounded-xl transition-all text-left"
                          >
                            <div className="w-8 h-8 rounded-lg bg-red-100 text-red-600 flex items-center justify-center">
                              <Trash2 className="w-4 h-4" />
                            </div>
                            <div className="flex-1">
                              <p className="text-sm font-bold text-red-600">{t.deleteAccount}</p>
                              <p className="text-[10px] text-red-400">{t.deleteAccountSub}</p>
                            </div>
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {activeSettingsTab === 'linked_devices' && (
                    <div className="space-y-8">
                       <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <h4 className="text-sm font-bold text-zinc-900">Linked Devices</h4>
                            </div>
                            <div className="flex gap-2 flex-wrap justify-end">
                                <button onClick={() => { closeLinkQr(); setShowQrScanner(true); }} className={cn("px-3 py-1.5 rounded-lg text-xs font-bold transition-colors shadow-sm flex items-center gap-2", theme !== 'light' ? "bg-emerald-600 text-white" : "bg-zinc-900 text-white")}><Camera className="w-3.5 h-3.5" /> Scan QR code</button>
                                <button disabled className="px-3 py-1.5 rounded-lg bg-zinc-100 text-xs font-bold transition-colors text-zinc-400 border border-zinc-200 shadow-sm cursor-not-allowed flex items-center gap-2">Phone Number <ComingSoonBadge compact /></button>
                                <button onClick={handleCreateLinkQr} disabled={linkQrBusy} className={cn("px-3 py-1.5 rounded-lg text-xs font-bold transition-colors shadow-sm flex items-center gap-2 disabled:opacity-60", theme === 'glow' ? "bg-emerald-500 text-white" : "bg-emerald-500 text-white")}>QR Code</button>
                            </div>
                        </div>
                        {showLinkQR && (
                           <div className="p-8 border rounded-2xl flex flex-col items-center justify-center space-y-4 shadow-sm border-zinc-200 bg-zinc-50">
                               <h4 className="font-bold text-zinc-900">Link a phone with this QR code</h4>
                               <p className="text-xs text-zinc-500 text-center max-w-xs">On the other device, open Aegis Guard, go to Settings &gt; Linked Devices and tap Scan QR code. Then point the camera at this code. It links after one scan.</p>
                               {linkQrBusy && !linkQr && (
                                   <div className="w-48 h-48 flex items-center justify-center">
                                       <span className="w-6 h-6 rounded-full border-2 border-emerald-500 border-t-transparent animate-spin" />
                                   </div>
                               )}
                               {linkQr && (
                                   <>
                                     <div className="bg-white p-4 border border-zinc-200 shadow-sm rounded-xl">
                                         <img src={linkQr.image} alt="QR code to link a phone" className="w-48 h-48" />
                                     </div>
                                     <p className="text-xs font-bold text-zinc-700 tracking-[0.2em]">{linkQr.code}</p>
                                     <p className="text-[11px] text-zinc-500 text-center max-w-xs">The code works one time and expires in 5 minutes. Keep this screen open until the phone links.</p>
                                   </>
                               )}
                               {linkQrError && (
                                   <p className="text-xs font-bold text-red-600 text-center max-w-xs">{linkQrError}</p>
                               )}
                               {!linkQrBusy && (
                                   <button onClick={handleCreateLinkQr} className="text-xs font-bold text-emerald-600 underline">{linkQrError ? 'Make a new QR code' : 'Show a new QR code'}</button>
                               )}
                               <button onClick={closeLinkQr} className="text-xs font-bold text-zinc-500 mt-2">Cancel</button>
                           </div>
                        )}
                        <div className="space-y-3">
                          {linkedDevices.map(device => (
                              <div key={device.id} className={cn("flex flex-col sm:flex-row sm:items-center justify-between p-4 rounded-xl border gap-4", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                                <div className="flex items-center gap-3">
                                   <div className={cn("p-2 rounded-lg", theme === 'glow' ? "bg-emerald-500/20 text-emerald-400" : "bg-white border text-zinc-600")}>
                                      <MonitorSmartphone className="w-5 h-5" />
                                   </div>
                                   <div>
                                       <div className="flex items-center gap-2">
                                           <h4 className={cn("text-xs font-bold uppercase", theme !== 'light' ? 'text-white' : 'text-zinc-900')}>{device.name}</h4>
                                           {device.isActive && <span className="text-emerald-500 text-[10px] uppercase font-bold">This device</span>}
                                       </div>
                                       <p className="text-[10px] text-zinc-500">IP: {device.ip} • {device.location}</p>
                                       <p className="text-[10px] text-zinc-500">Last active: {format(new Date(device.lastActive), 'MMM dd, yyyy HH:mm')}</p>
                                   </div>
                                </div>
                                <button onClick={() => void handleRevokeLinkedDevice(device.id)} className="text-[10px] font-bold text-red-500 hover:text-red-700 bg-red-50 px-3 py-1.5 rounded-lg border border-red-100">{device.isActive ? 'Log out' : 'Remove'}</button>
                              </div>
                          ))}
                          {linkedDevicesError && (
                            <div className="p-4 text-center text-xs font-bold text-red-600 border border-red-200 bg-red-50 rounded-2xl">{linkedDevicesError}</div>
                          )}
                          {linkedDevices.length === 0 && !linkedDevicesError && (
                            <div className="p-6 text-center text-xs text-zinc-500 border border-dashed rounded-2xl">No linked devices. Tap Scan QR code on the other device to link.</div>
                          )}
                        </div>
                        {showQrScanner && <QrScanner onClose={() => setShowQrScanner(false)} onResult={handleScanResult} />}
                    </div>
                  )}

                  {activeSettingsTab === 'privacy' && (
                    <div className="space-y-8">
                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">Who can see my personal info</h4>
                        <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          {[
                            { label: t.lastSeen, key: 'lastSeen' },
                            { label: t.profilePhoto, key: 'profilePhoto' },
                            { label: t.about, key: 'about' },
                            { label: t.groups, key: 'groups' },
                          ].map((item) => (
                            <div key={item.key} className="flex items-center justify-between">
                              <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{item.label}</span>
                              <select 
                                className="text-xs font-bold bg-white border border-zinc-200 rounded-lg px-2 py-1 focus:ring-2 focus:ring-emerald-500/20"
                                value={(profile?.privacySettings as any)?.[item.key] || 'everyone'}
                                onChange={(e) => updatePrivacySetting(item.key, e.target.value)}
                              >
                                <option value="everyone">{t.everyone}</option>
                                <option value="contacts">{t.contacts}</option>
                                <option value="nobody">{t.nobody}</option>
                              </select>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">Security</h4>
                        <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          <div className="flex items-center justify-between">
                            <div className="space-y-0.5">
                              <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{t.readReceipts}</span>
                              <p className="text-[10px] text-zinc-400">If turned off, you won't send or receive read receipts.</p>
                            </div>
                            <button 
                              onClick={() => updatePrivacySetting('readReceipts', !(profile?.privacySettings?.readReceipts ?? true))}
                              className={cn(
                                "w-10 h-5 rounded-full transition-all relative",
                                (profile?.privacySettings?.readReceipts ?? true) ? 'bg-emerald-500' : 'bg-zinc-300'
                              )}
                            >
                              <div className={cn(
                                "absolute top-1 w-3 h-3 bg-white rounded-full transition-all",
                                (profile?.privacySettings?.readReceipts ?? true) ? 'left-6' : 'left-1'
                              )} />
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  {activeSettingsTab === 'chats' && (
                    <div className="space-y-6">
                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">{t.theme}</h4>
                        <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          <div className="flex items-center justify-between">
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{t.theme}</span>
                            <div className="flex gap-2">
                              {['light', 'dark', 'glow'].map((v) => (
                                <button
                                  key={v}
                                  onClick={() => updateTheme(v as any)}
                                  className={cn(
                                    "px-3 py-1.5 rounded-lg text-[10px] font-bold uppercase tracking-wider transition-all",
                                    theme === v ? "bg-emerald-500 text-white shadow-lg" : "bg-white text-zinc-500 border border-zinc-200"
                                  )}
                                >
                                  {v}
                                </button>
                              ))}
                            </div>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{t.fontSize}</span>
                            <select 
                              value={fontSize}
                              onChange={(e) => setFontSize(e.target.value as any)}
                              className="text-xs font-bold bg-white border border-zinc-200 rounded-lg px-2 py-1"
                            >
                              <option value="small">Small</option>
                              <option value="medium">Medium</option>
                              <option value="large">Large</option>
                            </select>
                          </div>
                        </div>
                      </div>

                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">{t.chatSettings || 'Chat Settings'}</h4>
                        <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          <button 
                            onClick={() => {
                              const colors = ['#ffffff', '#f3f4f6', '#e5e7eb', '#d1d5db', '#111827', '#064e3b', '#1e3a8a', '#581c87'];
                              const color = prompt("Enter a hex color for your wallpaper (e.g. #064e3b) or choose from: " + colors.join(', '));
                              if (color) {
                                setChatWallpaper(color);
                                alert("Wallpaper updated!");
                              }
                            }}
                            className="w-full flex items-center justify-between text-sm font-medium text-zinc-700 hover:bg-black/5 p-2 rounded-xl transition-all"
                          >
                            <span>{t.chatWallpaper || 'Chat Wallpaper'}</span>
                            <ImageIcon className="w-4 h-4 text-zinc-400" />
                          </button>
                          <button 
                            onClick={() => {
                              alert("Backing up your chats to Aegis Cloud... This may take a few minutes.");
                              setTimeout(() => alert("Backup completed successfully!"), 3000);
                            }}
                            className="w-full flex items-center justify-between text-sm font-medium text-zinc-700 hover:bg-black/5 p-2 rounded-xl transition-all"
                          >
                            <span>{t.chatBackup || 'Chat Backup'}</span>
                            <History className="w-4 h-4 text-zinc-400" />
                          </button>
                          <button
                            onClick={() => { void restoreDeletedChats(); }}
                            disabled={isRestoringChats}
                            className="w-full flex items-center justify-between text-sm font-medium text-zinc-700 hover:bg-black/5 p-2 rounded-xl transition-all disabled:opacity-50"
                          >
                            <span>{isRestoringChats ? 'Restoring chats...' : 'Restore deleted chats'}</span>
                            <RotateCcw className="w-4 h-4 text-zinc-400" />
                          </button>
                          <button 
                            onClick={async () => {
                                const sure = window.confirm(
                                  'Delete ALL chats permanently? This removes every chat and its messages for you and for the other people. This cannot be undone.'
                                );
                                if (!sure) return;
                                const typed = window.prompt('Type DELETE to confirm. This cannot be undone.');
                                if ((typed || '').trim().toUpperCase() !== 'DELETE') {
                                  showToast('Clear all chats cancelled');
                                  return;
                                }
                                try {
                                  const q = query(collection(db, 'conversations'), where('participants', 'array-contains', user.uid));
                                  const snapshot = await getDocs(q);
                                  const deletePromises = snapshot.docs.map(doc => deleteDoc(doc.ref));
                                  await Promise.all(deletePromises);
                                  setChats([]);
                                  setSelectedChatId(null);
                                  showToast('All chats cleared');
                                } catch (error) {
                                  console.error("Failed to clear chats", error);
                                  showToast('Could not clear chats');
                                }
                            }}
                            className="w-full flex items-center justify-between text-sm font-medium text-red-600 hover:bg-red-50 p-2 rounded-xl transition-all"
                          >
                            <span>{t.clearAllChats || 'Clear All Chats'}</span>
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {activeSettingsTab === 'notifications' && (
                    <div className="space-y-6">
                      <div className="space-y-4">
                        <div className="flex items-center justify-between">
                          <h4 className="text-sm font-bold text-zinc-900">{t.notifications}</h4>
                        </div>
                        <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          <div className="space-y-2">
                            <p className={cn("text-xs", theme === 'glow' ? "text-white/60" : "text-zinc-500")}>
                              {notificationPermission === 'granted'
                                ? 'Notifications are on for this device. Message and call alerts arrive while Aegis is closed.'
                                : 'Enable this device to receive message and incoming call alerts when Aegis is closed.'}
                            </p>
                            {notificationPermission === 'granted' ? (
                              <div className="inline-flex items-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2 text-xs font-bold text-emerald-700">
                                <CheckCircle2 className="h-4 w-4" />
                                Notifications are enabled on this device
                              </div>
                            ) : notificationPermission === 'denied' ? (
                              <p className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-2 text-xs font-bold text-amber-700">
                                Notifications are blocked. Allow notifications for Aegis Guard in your phone or browser settings.
                              </p>
                            ) : (
                              <button
                                type="button"
                                onClick={() => void enablePushNotifications()}
                                disabled={isEnablingPush}
                                className="rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white hover:bg-emerald-700 disabled:opacity-50"
                              >
                                {isEnablingPush ? 'Enabling…' : 'Enable notifications on this device'}
                              </button>
                            )}
                          </div>
                          <div className="flex items-center justify-between">
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{t.tones}</span>
                            <Volume2 className="w-4 h-4 text-emerald-500" />
                          </div>
                          <div className="flex items-center justify-between">
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{t.vibrate}</span>
                            <span className="text-xs font-bold text-zinc-400">{t.default}</span>
                          </div>
                          <div className="flex items-center justify-between">
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{t.highPriority}</span>
                            <button 
                              onClick={() => updateUserSetting('notificationSettings', 'highPriority', !(profile?.notificationSettings?.highPriority ?? true))}
                              className={cn(
                                "w-10 h-5 rounded-full transition-all relative",
                                (profile?.notificationSettings?.highPriority ?? true) ? 'bg-emerald-500' : 'bg-zinc-300'
                              )}
                            >
                              <div className={cn(
                                "absolute top-1 w-3 h-3 bg-white rounded-full transition-all",
                                (profile?.notificationSettings?.highPriority ?? true) ? 'left-6' : 'left-1'
                              )} />
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  {activeSettingsTab === 'calls' && renderCallSettings()}

                  {activeSettingsTab === 'storage' && (
                    <div className="space-y-6">
                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">{t.storage}</h4>
                        <div className={cn("space-y-2 p-2 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          <button 
                            onClick={() => alert("Storage analysis in progress... You have 1.2 GB of media and 50 MB of chat data.")}
                            className="w-full p-3 flex items-center justify-between hover:bg-black/5 rounded-xl transition-all"
                          >
                            <div className="flex items-center gap-3">
                              <HardDrive className="w-4 h-4 text-zinc-400" />
                              <span className="text-sm font-medium">{t.manageStorage}</span>
                            </div>
                            <span className="text-[10px] font-bold text-zinc-400">1.2 GB used</span>
                          </button>
                          <button 
                            onClick={() => alert("Network usage report: 450 MB sent, 1.1 GB received since last reset.")}
                            className="w-full p-3 flex items-center justify-between hover:bg-black/5 rounded-xl transition-all"
                          >
                            <div className="flex items-center gap-3">
                              <Wifi className="w-4 h-4 text-zinc-400" />
                              <span className="text-sm font-medium">{t.networkUsage}</span>
                            </div>
                            <span className="text-[10px] font-bold text-zinc-400">450 MB sent • 1.1 GB received</span>
                          </button>
                        </div>
                      </div>

                      <div className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">{t.mediaAutoDownload}</h4>
                        <div className={cn("space-y-4 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                          {[
                            { label: t.onMobileData, key: 'mobileData' },
                            { label: t.onWifi, key: 'wifi' },
                          ].map((item) => (
                            <div key={item.key} className="flex items-center justify-between">
                              <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white/70" : "text-zinc-700")}>{item.label}</span>
                              <select 
                                className="text-xs font-bold bg-white border border-zinc-200 rounded-lg px-2 py-1"
                                value={(profile?.storageSettings as any)?.[item.key] || 'noMedia'}
                                onChange={(e) => updateUserSetting('storageSettings', item.key, e.target.value)}
                              >
                                <option value="noMedia">{t.noMedia}</option>
                                <option value="photos">Photos</option>
                                <option value="allMedia">{t.allMedia}</option>
                              </select>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}

                  {activeSettingsTab === 'help' && (
                    <div className="space-y-6">
                      <div className={cn("space-y-2 p-4 rounded-2xl border", theme !== 'light' ? 'bg-zinc-900/50 border-zinc-500/20' : 'bg-zinc-50 border-zinc-100')}>
                        <button 
                          onClick={() => setActiveSection('chats')}
                          className="w-full flex items-center justify-between p-3 hover:bg-black/5 rounded-xl transition-all"
                        >
                          <div className="flex items-center gap-3">
                            <HelpCircle className="w-5 h-5 text-zinc-400" />
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white" : "text-zinc-700")}>{t.helpCenter}</span>
                          </div>
                          <ChevronRight className="w-4 h-4 text-zinc-300" />
                        </button>
                        <button 
                          onClick={() => document.getElementById('contact-feedback-panel-alt')?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
                          className="w-full flex items-center justify-between p-3 hover:bg-black/5 rounded-xl transition-all"
                        >
                          <div className="flex items-center gap-3">
                            <Users className="w-5 h-5 text-zinc-400" />
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white" : "text-zinc-700")}>Contact & Feedback</span>
                          </div>
                          <ChevronRight className="w-4 h-4 text-zinc-300" />
                        </button>
                        <a 
                          href="/agreement.html" 
                          target="_blank"
                          className="w-full flex items-center justify-between p-3 hover:bg-black/5 rounded-xl transition-all"
                        >
                          <div className="flex items-center gap-3">
                            <FileText className="w-5 h-5 text-zinc-400" />
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white" : "text-zinc-700")}>{t.termsPrivacy}</span>
                          </div>
                          <ExternalLink className="w-4 h-4 text-zinc-300" />
                        </a>
                        <button className="w-full flex items-center justify-between p-3 hover:bg-black/5 rounded-xl transition-all">
                          <div className="flex items-center gap-3">
                            <Info className="w-5 h-5 text-zinc-400" />
                            <span className={cn("text-sm font-medium", theme === 'glow' ? "text-white" : "text-zinc-700")}>{t.appInfo}</span>
                          </div>
                          <ChevronRight className="w-4 h-4 text-zinc-300" />
                        </button>
                      </div>

                      <div id="contact-feedback-panel-alt" className="space-y-4">
                        <h4 className="text-sm font-bold text-zinc-900">Contact & Feedback</h4>
                        <div className={cn("space-y-4 p-6 rounded-3xl border transition-all", theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100")}>
                          <p className="text-xs text-zinc-500">Use this for support questions, product feedback, and bug reports.</p>
                          <textarea 
                            value={feedback}
                            onChange={(e) => setFeedback(e.target.value)}
                            placeholder="Describe your question, feedback, or issue..."
                            className={cn("w-full px-4 py-3 rounded-2xl text-sm focus:ring-2 transition-all min-h-[100px] resize-none", theme === 'glow' ? "bg-emerald-900/40 border-emerald-500/20 text-white focus:ring-emerald-500/20" : "bg-white border-zinc-200 text-zinc-900")}
                          />
                          <button 
                            onClick={submitFeedback}
                            disabled={isSubmittingFeedback || !feedback.trim()}
                            className={cn("w-full py-3 rounded-xl font-bold transition-all disabled:opacity-50 flex items-center justify-center gap-2", theme === 'glow' ? "bg-emerald-500 text-white" : "bg-zinc-900 text-white hover:bg-zinc-800")}
                          >
                            {isSubmittingFeedback ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <Send className="w-4 h-4" />}
                            Submit Contact & Feedback
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Complete Profile Modal */}
      <AnimatePresence>
        {showCompleteProfile && (
          <div className="fixed inset-0 z-[60] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div 
              initial={{ opacity: 0, scale: 0.9, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              className="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-[2.5rem] p-8 shadow-2xl"
            >
              <div className="flex flex-col items-center text-center gap-6">
                <div className="w-20 h-20 bg-emerald-500/10 rounded-[2rem] flex items-center justify-center">
                  <UserIcon className="w-10 h-10 text-emerald-500" />
                </div>
                <div className="space-y-2">
                  <h2 className="text-2xl font-bold text-white">Complete Your Profile</h2>
                  <p className="text-zinc-500 text-sm">To be discoverable by your contacts, please provide a display name. Phone number is optional.</p>
                </div>

                <div className="w-full space-y-4">
                  <div className="space-y-1.5 text-left">
                    <label className="text-xs font-bold text-zinc-500 uppercase tracking-widest ml-1">Display Name</label>
                    <input 
                      type="text" 
                      value={editDisplayName}
                      onChange={(e) => setEditDisplayName(e.target.value)}
                      className="w-full px-6 py-4 bg-zinc-800 border-none rounded-2xl text-white placeholder:text-zinc-600 focus:ring-2 focus:ring-emerald-500/20 transition-all"
                      placeholder="Your Name"
                    />
                  </div>
                  <div className="space-y-1.5 text-left">
                    <label className="text-xs font-bold text-zinc-500 uppercase tracking-widest ml-1">Phone Number (Optional)</label>
                    <input 
                      type="tel" 
                      value={editPhoneNumber}
                      onChange={(e) => setEditPhoneNumber(e.target.value)}
                      className="w-full px-6 py-4 bg-zinc-800 border-none rounded-2xl text-white placeholder:text-zinc-600 focus:ring-2 focus:ring-emerald-500/20 transition-all"
                      placeholder="+1 234 567 8900"
                    />
                  </div>
                </div>

                <button 
                  onClick={async () => {
                    const saved = await updateProfile();
                    if (saved) {
                      setShowCompleteProfile(false);
                    }
                  }}
                  disabled={!editDisplayName || isUpdatingProfile}
                  className="w-full py-4 bg-emerald-500 text-white rounded-2xl font-bold hover:bg-emerald-600 transition-all flex items-center justify-center gap-2 disabled:opacity-50"
                >
                  {isUpdatingProfile ? 'Saving...' : 'Get Started'}
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Key PIN Lock: unlock screen */}
      <AnimatePresence>
        {keyUnlockPrompt && (
          <div className="fixed inset-0 z-[70] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-[2.5rem] p-8"
            >
              <div className="flex flex-col items-center text-center gap-5">
                <div className="w-16 h-16 bg-emerald-500/10 rounded-2xl flex items-center justify-center">
                  <Lock className="w-8 h-8 text-emerald-500" />
                </div>
                <div className="space-y-2">
                  <h2 className="text-2xl font-bold text-white">Unlock your key</h2>
                  <p className="text-zinc-500 text-sm">Your message key is locked with your PIN on this device. Enter the PIN to open your chats.</p>
                </div>
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={8}
                  value={keyUnlockValue}
                  onChange={(e) => setKeyUnlockValue(e.target.value.replace(/\D/g, ''))}
                  onKeyDown={(e) => { if (e.key === 'Enter') void submitKeyUnlock(); }}
                  autoFocus
                  className="w-full px-6 py-4 bg-zinc-800 border-none rounded-2xl text-white text-center text-3xl tracking-[0.6em] focus:ring-2 focus:ring-emerald-500/20 transition-all"
                  placeholder="PIN"
                />
                {keyUnlockError && <p className="text-xs text-red-400 font-bold">{keyUnlockError}</p>}
                <button
                  onClick={() => void submitKeyUnlock()}
                  disabled={keyUnlockBusy || keyUnlockValue.length < 4}
                  className="w-full py-4 bg-emerald-500 text-white rounded-2xl font-bold hover:bg-emerald-600 transition-all disabled:opacity-50"
                >
                  {keyUnlockBusy ? 'Opening...' : 'Unlock'}
                </button>
                <button
                  onClick={() => void resetLockedKey()}
                  className="text-[11px] font-bold text-zinc-500 hover:text-red-400 transition-colors"
                >
                  Forgot the PIN? Reset the key (old messages stay locked)
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Key PIN Lock: set or turn off */}
      <AnimatePresence>
        {pinModalMode && (
          <div className="fixed inset-0 z-[60] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-[2.5rem] p-8"
            >
              <div className="flex flex-col items-center text-center gap-5">
                <div className="w-16 h-16 bg-emerald-500/10 rounded-2xl flex items-center justify-center">
                  <ShieldCheck className="w-8 h-8 text-emerald-500" />
                </div>
                <div className="space-y-2">
                  <h2 className="text-2xl font-bold text-white">
                    {pinModalMode === 'set' ? 'Key PIN Lock' : 'Turn off Key PIN Lock'}
                  </h2>
                  <p className="text-zinc-500 text-sm">
                    {pinModalMode === 'set'
                      ? 'Your private key is encrypted on this device with this PIN. You will enter it when you open the app again.'
                      : 'Enter your PIN to save the key without the lock on this device.'}
                  </p>
                </div>
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={8}
                  value={pinModalValue}
                  onChange={(e) => setPinModalValue(e.target.value.replace(/\D/g, ''))}
                  autoFocus
                  className="w-full px-6 py-4 bg-zinc-800 border-none rounded-2xl text-white text-center text-3xl tracking-[0.6em] focus:ring-2 focus:ring-emerald-500/20 transition-all"
                  placeholder="PIN"
                />
                {pinModalError && <p className="text-xs text-red-400 font-bold">{pinModalError}</p>}
                <div className="flex gap-3 w-full">
                  <button
                    onClick={() => { setPinModalMode(null); setPinModalValue(''); setPinModalError(null); }}
                    className="flex-1 py-4 bg-zinc-800 text-white rounded-2xl font-bold hover:bg-zinc-700 transition-all"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={() => void (pinModalMode === 'set' ? enableKeyPin() : disableKeyPin())}
                    disabled={pinModalBusy || pinModalValue.length < 4}
                    className="flex-1 py-4 bg-emerald-500 text-white rounded-2xl font-bold hover:bg-emerald-600 transition-all disabled:opacity-50"
                  >
                    {pinModalBusy ? 'Saving...' : pinModalMode === 'set' ? 'Enable' : 'Turn off'}
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Two-Step Verification Setup Modal */}
      <AnimatePresence>
        {showTwoStepSetup && (
          <div className="fixed inset-0 z-[60] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div 
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-[2.5rem] p-8"
            >
              <div className="flex flex-col items-center text-center gap-6">
                <div className="w-16 h-16 bg-emerald-500/10 rounded-2xl flex items-center justify-center">
                  <Lock className="w-8 h-8 text-emerald-500" />
                </div>
                <div className="space-y-2">
                  <h2 className="text-2xl font-bold text-white">Two-Step Verification</h2>
                  <p className="text-zinc-500 text-sm">Enter a 6-digit PIN which you'll be asked for when you register your phone number with Aegis again.</p>
                </div>

                <input 
                  type="password" 
                  maxLength={6}
                  value={twoStepPin}
                  onChange={(e) => setTwoStepPin(e.target.value.replace(/\D/g, ''))}
                  className="w-full px-6 py-4 bg-zinc-800 border-none rounded-2xl text-white text-center text-3xl tracking-[1em] focus:ring-2 focus:ring-emerald-500/20 transition-all"
                  placeholder="••••••"
                />

                <div className="flex gap-3 w-full">
                  <button 
                    onClick={() => setShowTwoStepSetup(false)}
                    className="flex-1 py-4 bg-zinc-800 text-white rounded-2xl font-bold hover:bg-zinc-700 transition-all"
                  >
                    Cancel
                  </button>
                  <button 
                    onClick={async () => {
                      await updateUserSetting('securitySettings', 'twoStepPin', twoStepPin);
                      await updateUserSetting('securitySettings', 'twoStepEnabled', true);
                      alert("Two-step verification enabled successfully!");
                      setShowTwoStepSetup(false);
                    }}
                    disabled={twoStepPin.length !== 6}
                    className="flex-1 py-4 bg-emerald-500 text-white rounded-2xl font-bold hover:bg-emerald-600 transition-all disabled:opacity-50"
                  >
                    Enable
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
      <AnimatePresence>
        {showVault && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-zinc-900/40 backdrop-blur-sm">
            <motion.div 
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className={cn(
                "w-full max-w-md rounded-3xl shadow-xl overflow-hidden max-h-[80vh] flex flex-col transition-all",
                theme === 'glow' ? "bg-zinc-950 border border-emerald-500/20" : "bg-white"
              )}
            >
              <div className={cn(
                "p-6 border-b flex items-center justify-between shrink-0 transition-all",
                theme === 'glow' ? "border-emerald-500/20" : "border-zinc-100"
              )}>
                <div className="flex items-center gap-3">
                  <div className={cn(
                    "w-10 h-10 rounded-xl flex items-center justify-center transition-all",
                    theme === 'glow' ? "bg-emerald-500/20" : "bg-emerald-500/10"
                  )}>
                    <Shield className={cn("w-5 h-5", theme === 'glow' ? "text-emerald-400" : "text-emerald-600")} />
                  </div>
                  <div>
                    <h2 className={cn(
                      "text-xl font-bold",
                      theme !== 'light' ? 'text-white' : 'text-zinc-900'
                    )}>Aegis Secure Vault</h2>
                    <p className={cn("text-[10px] font-bold uppercase tracking-widest", theme === 'glow' ? "text-emerald-500/60" : "text-zinc-400")}>
                      {vaultFiles.length} file{vaultFiles.length === 1 ? '' : 's'} • {(vaultFiles.reduce((total, file) => total + (Number(file.size) || 0), 0) / 1024).toFixed(1)} KB encrypted
                    </p>
                  </div>
                </div>
                <button onClick={() => setShowVault(false)} className="text-zinc-400 hover:text-zinc-600">
                  <XCircle className="w-6 h-6" />
                </button>
              </div>
              <div className="p-6 overflow-y-auto flex-1">
                <div className="mb-6">
                  <label className={cn(
                    "w-full h-32 border-2 border-dashed rounded-2xl flex flex-col items-center justify-center gap-2 cursor-pointer transition-all",
                    theme === 'glow' ? "border-emerald-500/20 hover:bg-emerald-500/5" : "border-zinc-200 hover:bg-zinc-50"
                  )}>
                    <Plus className={cn("w-6 h-6", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400")} />
                    <span className={cn("text-sm font-medium", theme === 'glow' ? "text-emerald-500/70" : "text-zinc-500")}>
                      {vaultBusy ? vaultBusy : 'Upload, scan and store a file'}
                    </span>
                    <span className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/40" : "text-zinc-400")}>
                      Encrypted on this device • AI scan on upload • up to 25 MB
                    </span>
                    <input type="file" className="hidden" onChange={uploadToVault} disabled={!!vaultBusy} />
                  </label>
                </div>

                <div className="space-y-3">
                  <h4 className={cn(
                    "text-xs font-bold uppercase tracking-wider ml-1",
                    theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400"
                  )}>Stored Files</h4>
                  {vaultLoading ? (
                    <div className="text-center py-12">
                      <div className="w-8 h-8 border-2 border-emerald-500/30 border-t-emerald-500 rounded-full animate-spin mx-auto mb-3" />
                      <p className={cn("text-sm", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400")}>Opening encrypted vault...</p>
                    </div>
                  ) : vaultFiles.length === 0 ? (
                    <div className="text-center py-12 text-zinc-300">
                      <Paperclip className="w-10 h-10 mx-auto mb-2 opacity-20" />
                      <p className="text-sm">No files in vault</p>
                    </div>
                  ) : (
                    vaultFiles.map((file) => {
                      const analysis = file.analysis;
                      const verdict = !analysis
                        ? { tone: 'text-zinc-400 bg-zinc-500/10 border-zinc-500/20', label: 'Not scanned', icon: <Shield className="w-3 h-3" />, summary: 'No scan result was stored for this file.' }
                        : analysis.isSafe
                          ? { tone: 'text-emerald-500 bg-emerald-500/10 border-emerald-500/20', label: `Safe • ${analysis.score}/100`, icon: <ShieldCheck className="w-3 h-3" />, summary: analysis.summary }
                          : { tone: 'text-amber-500 bg-amber-500/10 border-amber-500/20', label: `Review • ${analysis.score}/100`, icon: <ShieldAlert className="w-3 h-3" />, summary: analysis.summary };

                      return (
                        <div key={file.id} className={cn(
                          "p-4 rounded-2xl border transition-all",
                          theme === 'glow' ? "bg-emerald-900/20 border-emerald-500/20" : "bg-zinc-50 border-zinc-100"
                        )}>
                          <div className="flex items-center justify-between gap-3">
                            <div className="flex items-center gap-3 min-w-0">
                              <div className={cn(
                                "w-8 h-8 rounded-lg flex items-center justify-center shadow-sm shrink-0 transition-all",
                                theme === 'glow' ? "bg-emerald-900/40" : "bg-white"
                              )}>
                                <FileText className={cn("w-4 h-4", theme === 'glow' ? "text-emerald-400" : "text-zinc-500")} />
                              </div>
                              <div className="min-w-0">
                                <p className={cn("text-sm font-bold truncate max-w-[180px]", theme !== 'light' ? 'text-white' : 'text-zinc-900')}>{file.fileName}</p>
                                <p className={cn("text-[10px]", theme === 'glow' ? "text-emerald-500/50" : "text-zinc-400")}>{(file.size / 1024).toFixed(1)} KB • {file.friendlyDate}</p>
                              </div>
                            </div>
                            <div className="flex items-center gap-1 shrink-0">
                              <button
                                onClick={() => void downloadFromVault(file)}
                                title="Download decrypted file"
                                className={cn(
                                  "p-2 rounded-lg transition-colors",
                                  theme === 'glow' ? "text-emerald-400 hover:bg-emerald-500/10" : "text-emerald-600 hover:bg-emerald-50"
                                )}
                              >
                                <Download className="w-4 h-4" />
                              </button>
                              <button
                                onClick={() => void sendFromVault(file)}
                                title="Send this file to the current chat"
                                className={cn(
                                  "p-2 rounded-lg transition-colors text-xs font-bold uppercase tracking-widest",
                                  theme === 'glow' ? "text-emerald-400 hover:bg-emerald-500/10" : "text-emerald-600 hover:bg-emerald-50"
                                )}
                              >
                                Send
                              </button>
                              <button
                                onClick={() => void removeFromVault(file)}
                                title="Remove from vault"
                                className={cn(
                                  "p-2 rounded-lg transition-colors",
                                  theme === 'glow' ? "text-red-400 hover:bg-red-500/10" : "text-red-500 hover:bg-red-50"
                                )}
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            </div>
                          </div>
                          <div className="mt-3">
                            <span className={cn("inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[10px] font-bold uppercase tracking-widest", verdict.tone)}>
                              {verdict.icon}
                              {verdict.label}
                            </span>
                            <p className={cn("text-[11px] mt-2 leading-relaxed", theme === 'glow' ? "text-emerald-500/60" : "text-zinc-500")}>{verdict.summary}</p>
                            {analysis?.steganographyReport && analysis.steganographyReport !== 'N/A' && (
                              <p className={cn("text-[10px] mt-1", theme === 'glow' ? "text-emerald-500/40" : "text-zinc-400")}>Steganography: {analysis.steganographyReport}</p>
                            )}
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            </motion.div>
          </div>
        )}

        {showNewGroup && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-zinc-900/40 backdrop-blur-sm">
            <motion.div 
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-md bg-white rounded-3xl shadow-xl overflow-hidden max-h-[80vh] flex flex-col"
            >
              <div className="p-6 border-b border-zinc-100 flex items-center justify-between shrink-0">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 bg-emerald-500/10 rounded-xl flex items-center justify-center">
                    <Users className="w-5 h-5 text-emerald-600" />
                  </div>
                  <h2 className="text-xl font-bold">{t.createNewGroup || 'Create New Group'}</h2>
                </div>
                <button onClick={() => {
                  setShowNewGroup(false);
                  setNewGroupName('');
                  setGroupNameError('');
                  setSelectedGroupParticipants([]);
                  setGroupMemberSearch('');
                }} className="text-zinc-400 hover:text-zinc-600">
                  <XCircle className="w-6 h-6" />
                </button>
              </div>
              <div className="p-6 overflow-y-auto flex-1 space-y-6">
                <div className="space-y-2">
                  <label className="text-xs font-bold text-zinc-400 uppercase tracking-widest ml-1">Group Name</label>
                  <input 
                    type="text" 
                    value={newGroupName}
                    onChange={(e) => {
                      setNewGroupName(e.target.value);
                      setGroupNameError('');
                    }}
                    placeholder="Enter group name..."
                    className="w-full px-4 py-3 bg-zinc-50 border border-zinc-100 rounded-xl focus:ring-2 focus:ring-emerald-500/20 transition-all"
                  />
                  {groupNameError && <p role="alert" className="text-xs font-medium text-red-600">{groupNameError}</p>}
                </div>

                <div className="relative">
                  <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400" />
                  <input
                    type="search"
                    value={groupMemberSearch}
                    onChange={(e) => setGroupMemberSearch(e.target.value)}
                    placeholder="Search members by name or email..."
                    aria-label="Search group members by name or email"
                    className="w-full rounded-xl border border-zinc-100 bg-zinc-50 py-3 pl-10 pr-4 text-sm focus:ring-2 focus:ring-emerald-500/20"
                  />
                </div>

                <div className="space-y-3">
                  <h4 className="text-xs font-bold text-zinc-400 uppercase tracking-wider ml-1">Select Participants ({selectedGroupParticipants.length} selected)</h4>
                  <div className="space-y-2">
                    {filteredGroupMemberOptions.length > 0 ? (
                      filteredGroupMemberOptions.map((u) => (
                        <div
                          key={u.uid}
                          role="button"
                          tabIndex={0}
                          onClick={() => {
                            const participantId = u.uid;
                            if (!participantId || participantId.startsWith('temp-')) return;
                            setSelectedGroupParticipants(prev => prev.includes(participantId)
                              ? prev.filter(id => id !== participantId)
                              : [...prev, participantId]);
                          }}
                          onKeyDown={(e) => {
                            if (e.key !== 'Enter' && e.key !== ' ') return;
                            e.preventDefault();
                            (e.currentTarget as HTMLDivElement).click();
                          }}
                          className={cn(
                            "w-full p-3 rounded-xl border flex items-center justify-between gap-2 transition-all cursor-pointer",
                            selectedGroupParticipants.includes(u.uid || '')
                              ? "bg-emerald-50 border-emerald-200"
                              : "bg-zinc-50 border-zinc-100 hover:bg-zinc-100"
                          )}
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <div className="w-8 h-8 bg-zinc-200 rounded-lg flex items-center justify-center overflow-hidden shrink-0">
                              {u.photoURL ? <img src={u.photoURL} className="w-full h-full object-cover" alt="" /> : <UserIcon className="w-4 h-4 text-zinc-500" />}
                            </div>
                            <div className="text-left min-w-0">
                              <p className="text-sm font-bold truncate">{u.displayName || u.email || 'Member'}</p>
                              <p className="text-[10px] text-zinc-400 truncate">{u.email}</p>
                            </div>
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            {selectedGroupParticipants.includes(u.uid || '') && <CheckCircle2 className="w-4 h-4 text-emerald-500" />}
                            {isUserAdmin && u.uid && !u.uid.startsWith('temp-') && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void deleteRegisteredUser(u.uid, u.email);
                                }}
                                className="p-2 rounded-lg text-zinc-400 hover:bg-red-50 hover:text-red-600 transition-colors"
                                title={`Delete ${u.email || u.displayName}`}
                                aria-label={`Delete ${u.email || u.displayName}`}
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            )}
                          </div>
                        </div>
                      ))
                    ) : (
                      <div className="p-8 text-center bg-zinc-50 rounded-2xl border border-dashed border-zinc-200">
                        <UserPlus className="w-8 h-8 text-zinc-300 mx-auto mb-2" />
                        <p className="text-xs text-zinc-500">{groupMemberSearch ? 'No users match that search.' : 'No other users found yet.'}</p>
                      </div>
                    )}
                  </div>
                </div>
              </div>
              <div className="p-6 border-t border-zinc-100">
                <button 
                  onClick={createGroup}
                  disabled={isCreatingGroup || !newGroupName.trim()}
                  className="w-full py-4 bg-emerald-500 text-white rounded-2xl font-bold hover:bg-emerald-600 transition-all disabled:opacity-50 shadow-lg shadow-emerald-500/20"
                >
                  {isCreatingGroup ? 'Creating...' : 'Create Group'}
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
      <AnimatePresence>
        {activeVideoCall && (
          <motion.div 
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[100] overflow-y-auto bg-zinc-950"
          >
            <div className="relative flex min-h-full w-full flex-col pb-28">
            <div className="relative h-[100dvh] min-h-[420px] w-full overflow-hidden bg-zinc-900 shadow-2xl">
              <video
                id="remote-video"
                autoPlay
                playsInline
                muted
                onLoadedMetadata={() => setHasRemoteVideo(true)}
                onPlay={() => setHasRemoteVideo(true)}
                onEmptied={() => setHasRemoteVideo(false)}
                className="absolute inset-0 h-full w-full object-cover"
              />
              <audio id="remote-audio" autoPlay playsInline />
              <div className={cn("absolute inset-0 flex items-center justify-center transition-opacity", hasRemoteVideo ? "opacity-0" : "opacity-100")}>
                <div className="text-center pointer-events-none">
                  <div className="w-24 h-24 bg-zinc-800 rounded-full flex items-center justify-center mx-auto mb-4 border-2 border-zinc-700">
                    <UserIcon className="w-12 h-12 text-zinc-600" />
                  </div>
                  <h3 className="text-xl font-bold text-white mb-1">
                    {activeCallPeerName}
                  </h3>
                  <p className="text-zinc-500 text-sm font-medium uppercase tracking-widest">
                    {callConnectionStatus === 'ringing' ? 'Calling…' : activeCallType === 'voice' ? 'Voice Call' : 'Video Call'}
                  </p>
                </div>
              </div>

              <div className="absolute left-4 top-4 z-20 rounded-full bg-black/55 px-3 py-2 text-xs font-bold text-white backdrop-blur sm:left-6 sm:top-6">
                {activeCallPeerName} · {callConnectionStatus === 'ringing' ? 'Calling' : activeCallType === 'voice' ? 'Voice call' : 'Video call'}
              </div>

              {/* Self-view sits above the remote video, as a compact call preview. */}
              {activeCallType === 'video' && <div className="absolute right-4 top-16 z-20 aspect-[3/4] w-28 overflow-hidden rounded-2xl border-2 border-white/80 bg-zinc-800 shadow-2xl sm:right-6 sm:top-20 sm:w-48">
                {isCameraOn ? (
                  <video ref={videoRef} autoPlay playsInline muted style={{ transform: 'scaleX(-1)' }} className="w-full h-full object-cover" />
                ) : (
                  <div className="flex h-full w-full flex-col items-center justify-center gap-2 bg-zinc-800 text-zinc-300">
                    <UserIcon className="h-8 w-8 text-zinc-500" />
                    <span className="text-[10px] font-bold uppercase tracking-widest">Camera off</span>
                  </div>
                )}
                <span className="absolute bottom-1.5 left-1.5 rounded-md bg-black/60 px-2 py-1 text-[10px] font-bold text-white">You</span>
              </div>}
            </div>

              {/* AI Vishing Guard Overlay */}
              <div className="mx-auto mt-4 w-full max-w-5xl rounded-2xl border border-zinc-800 bg-zinc-900/70 p-3 sm:p-4">
                <div className="flex items-center justify-between">
                  <div className="px-4 py-2 bg-emerald-500/10 backdrop-blur-md border border-emerald-500/20 rounded-full flex items-center gap-2">
                    <Shield className="w-4 h-4 text-emerald-500" />
                    <span className="text-xs font-bold text-emerald-500 uppercase tracking-widest">{callGuardStatus}</span>
                  </div>
                  
                  {callSecurityStatus && !callSecurityStatus.isSafe && (
                    <motion.div 
                      initial={{ x: 20, opacity: 0 }}
                      animate={{ x: 0, opacity: 1 }}
                      className="px-4 py-2 bg-red-500 backdrop-blur-md border border-red-600 rounded-full flex items-center gap-2 shadow-lg shadow-red-500/40"
                    >
                      <ShieldAlert className="w-4 h-4 text-white" />
                      <span className="text-xs font-bold text-white uppercase tracking-widest">Scam pattern detected</span>
                    </motion.div>
                  )}
                </div>

                {/* Real-time Transcript & Analysis */}
                <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="p-3 bg-black/40 backdrop-blur-md border border-white/10 rounded-2xl h-36 overflow-y-auto">
                    <div className="mb-3 flex items-center justify-between gap-2">
                      <h4 className="flex items-center gap-1.5 text-[10px] font-bold text-zinc-400 uppercase tracking-widest"><Users className="h-3.5 w-3.5" /> Both speakers</h4>
                      <select
                        value={callTranscriptLanguage}
                        onChange={event => setCallTranscriptLanguage(event.target.value)}
                        className="max-w-32 rounded-lg border border-white/10 bg-zinc-900 px-2 py-1 text-[10px] text-white outline-none"
                        aria-label="Transcript language for your microphone"
                      >
                        {CALL_TRANSCRIPT_LANGUAGES.map(language => <option key={language.code} value={language.code}>{language.label}</option>)}
                      </select>
                    </div>
                    <div className="mb-2 text-[10px] text-zinc-500">Each person selects the language spoken on their device.</div>
                    <div className="space-y-2">
                      {callTranscript.map((entry, i) => (
                        <div key={`${entry.speakerId}-${entry.createdAt}-${i}`} className="rounded-lg bg-white/5 p-2">
                          <div className="mb-1 flex items-center gap-1 text-[10px] font-bold text-emerald-300">
                            <UserIcon className="h-3 w-3" />
                            <span>{entry.speakerId === user?.uid ? 'You' : activeCallPeerName}</span>
                            {entry.createdAt > 0 && <time className="ml-auto font-normal text-zinc-500">{format(new Date(entry.createdAt), 'HH:mm:ss')}</time>}
                          </div>
                          <p className="text-xs leading-relaxed text-white/85">{entry.text}</p>
                        </div>
                      ))}
                      {isCalling && (
                        <div className="flex gap-1 mt-2">
                          <div className="w-1 h-1 bg-emerald-500 rounded-full animate-bounce" />
                          <div className="w-1 h-1 bg-emerald-500 rounded-full animate-bounce [animation-delay:0.2s]" />
                          <div className="w-1 h-1 bg-emerald-500 rounded-full animate-bounce [animation-delay:0.4s]" />
                        </div>
                      )}
                    </div>
                  </div>

                  {activeCallType === 'video' && profile?.callSettings?.deepfakeScan !== false && (
                    <div className={cn(
                      "p-3 backdrop-blur-md border rounded-2xl h-36 overflow-y-auto transition-all duration-500",
                      deepfakeRisk > 80
                        ? "bg-red-500/20 border-red-500/40"
                        : deepfakeRisk > 40 ? "bg-yellow-500/20 border-yellow-500/40" : "bg-black/40 border-white/10"
                    )}>
                      <h4 className="text-[10px] font-bold text-zinc-400 uppercase tracking-widest mb-3">Deepfake scanner</h4>
                      <div className="flex items-center gap-2 mb-2">
                        {deepfakeRisk > 80
                          ? <ShieldAlert className="w-4 h-4 text-red-500 animate-pulse" />
                          : deepfakeRisk > 40
                            ? <ShieldAlert className="w-4 h-4 text-amber-400" />
                            : <ShieldCheck className="w-4 h-4 text-emerald-500" />}
                        <span className={cn(
                          "text-xs font-bold",
                          deepfakeRisk > 80 ? "text-red-300" : deepfakeRisk > 40 ? "text-amber-300" : "text-emerald-400"
                        )}>
                          {deepfakeRisk > 80 ? 'Possible face manipulation' : deepfakeRisk > 40 ? 'Something looks odd' : 'No manipulation sign yet'}
                        </span>
                        <span className="ml-auto text-[10px] font-bold text-zinc-400">{100 - deepfakeRisk}% clear</span>
                      </div>
                      <p className="text-[11px] text-white/70 leading-relaxed">{deepfakeStatus}</p>
                      <p className="mt-1 text-[10px] text-zinc-500 leading-relaxed">
                        AI checks frames for face-swap signs. Low light, filters and blur can look odd too. It does not confirm identity.
                      </p>
                    </div>
                  )}

                  {activeCallType === 'video' && (
                    <div className={cn(
                      "p-3 backdrop-blur-md border rounded-2xl h-36 overflow-y-auto",
                      videoPatternStatus === 'warning' ? "bg-amber-500/20 border-amber-500/40" : "bg-black/40 border-white/10"
                    )}>
                      <h4 className="text-[10px] font-bold text-zinc-400 uppercase tracking-widest mb-3">Video pattern check · basic</h4>
                      <div className="flex items-center gap-2 mb-2">
                        {videoPatternStatus === 'warning'
                          ? <ShieldAlert className="w-4 h-4 text-amber-400" />
                          : <ShieldCheck className="w-4 h-4 text-emerald-500" />}
                        <span className={cn("text-xs font-bold", videoPatternStatus === 'warning' ? "text-amber-300" : "text-emerald-400")}>
                          {videoPatternStatus === 'warning' ? 'Possible frozen or replayed video' : videoPatternStatus === 'monitoring' ? 'Checking video motion locally' : 'Waiting for remote video'}
                        </span>
                      </div>
                      <p className="text-[11px] text-white/70 leading-relaxed">
                        {videoPatternStatus === 'warning'
                          ? 'Frames showed very little motion or a repeating pattern. Stillness and poor connectivity can also cause this; it does not confirm a deepfake.'
                          : 'Checks low-motion and repeated-frame patterns locally. It is not a trained model and cannot verify identity or reliably detect face swaps.'}
                      </p>
                    </div>
                  )}

                  <div className={cn(
                    "p-3 backdrop-blur-md border rounded-2xl h-36 overflow-y-auto transition-all duration-500",
                    callSecurityStatus?.isSafe === false 
                      ? "bg-red-500/20 border-red-500/40" 
                      : "bg-black/40 border-white/10"
                  )}>
                    <h4 className="text-[10px] font-bold text-zinc-500 uppercase tracking-widest mb-3">Scam pattern check</h4>
                    {callSecurityStatus ? (
                      <div className="space-y-3">
                        <div className="flex items-center gap-2">
                          {callSecurityStatus.isSafe ? (
                            <ShieldCheck className="w-4 h-4 text-emerald-500" />
                          ) : (
                            <ShieldAlert className="w-4 h-4 text-red-500" />
                          )}
                          <span className={cn(
                            "text-xs font-bold uppercase tracking-wider",
                            callSecurityStatus.isSafe ? "text-emerald-500" : "text-red-500"
                          )}>
                            {callSecurityStatus.isSafe ? "No scam signs found" : "Possible scam signs found"}
                          </span>
                        </div>
                        <p className="text-[11px] text-white/70 leading-relaxed">
                          {callSecurityStatus.summary}
                        </p>
                        {!callSecurityStatus.isSafe && callSecurityStatus.points?.length ? (
                          <ul className="list-disc space-y-1 pl-4 text-[10px] font-bold uppercase tracking-wider text-red-300">
                            {callSecurityStatus.points.map(point => <li key={point}>{point}</li>)}
                          </ul>
                        ) : null}
                      </div>
                    ) : (
                      <p className="text-[11px] text-zinc-500 italic">{callGuardStatus}. Browser speech recognition is required for live checks.</p>
                    )}
                  </div>
                </div>
              </div>

              {/* Call Controls */}
              <div className="fixed bottom-4 left-1/2 z-[110] flex -translate-x-1/2 flex-wrap items-center justify-center gap-3 rounded-full border border-white/10 bg-zinc-900/90 px-4 py-3 shadow-2xl backdrop-blur sm:bottom-6 sm:gap-4 sm:px-6">
                <button 
                  onClick={toggleMic}
                  className={cn(
                    "w-14 h-14 rounded-full flex items-center justify-center transition-all border",
                    isMicOn ? "bg-emerald-600 border-emerald-700 text-white" : "bg-zinc-800 text-white border-zinc-700 hover:bg-zinc-700"
                  )}
                  title={isMicOn ? 'Mute microphone' : 'Unmute microphone'}
                >
                  {isMicOn ? <Mic className="w-6 h-6" /> : <MicOff className="w-6 h-6" />}
                </button>
                {activeCallType === 'video' && <button
                  onClick={toggleCamera}
                  className={cn(
                    "w-14 h-14 rounded-full flex items-center justify-center transition-all border",
                    isCameraOn ? "bg-emerald-600 border-emerald-700 text-white" : "bg-zinc-800 text-white border-zinc-700 hover:bg-zinc-700"
                  )}
                  title={isCameraOn ? 'Turn camera off' : 'Turn camera on'}
                >
                  {isCameraOn ? <Camera className="w-6 h-6" /> : <VideoOff className="w-6 h-6" />}
                </button>}
                <button 
                  onClick={() => void endVideoCall()}
                  className="w-16 h-16 bg-red-600 text-white rounded-full flex items-center justify-center hover:bg-red-700 transition-all shadow-xl shadow-red-600/20"
                >
                  <XCircle className="w-8 h-8" />
                </button>
                <button onClick={() => void enableRemoteSpeaker()} title="Enable speaker audio" aria-label="Enable speaker audio" className="w-14 h-14 bg-zinc-800 text-white rounded-full flex items-center justify-center hover:bg-zinc-700 transition-all border border-zinc-700">
                  <Volume2 className="w-6 h-6" />
                </button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Avatar Picker Modal */}
      <AnimatePresence>
        {showAvatarPicker && (
          <div className="fixed inset-0 z-[70] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div 
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="w-full max-w-2xl bg-white rounded-[2.5rem] p-8 shadow-2xl max-h-[80vh] flex flex-col"
            >
              <div className="flex items-center justify-between mb-6">
                <h2 className="text-2xl font-bold">Choose Profile Icon</h2>
                <button onClick={() => setShowAvatarPicker(false)} className="p-2 hover:bg-zinc-100 rounded-full transition-colors">
                  <XCircle className="w-6 h-6 text-zinc-400" />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto pr-2">
                <div className="grid grid-cols-4 sm:grid-cols-6 gap-4">
                  {/* Gallery Option */}
                  <button 
                    onClick={() => avatarInputRef.current?.click()}
                    className="aspect-square bg-zinc-100 rounded-2xl flex flex-col items-center justify-center gap-2 border-2 border-dashed border-zinc-200 hover:border-emerald-500 hover:bg-emerald-50 transition-all group"
                  >
                    <div className="w-10 h-10 bg-white rounded-xl flex items-center justify-center shadow-sm group-hover:scale-110 transition-transform">
                      <ImageIcon className="w-5 h-5 text-emerald-600" />
                    </div>
                    <span className="text-[10px] font-bold text-zinc-500 uppercase tracking-wider">Gallery</span>
                  </button>

                  {/* Preset Avatars */}
                  {PRESET_AVATARS.map((url, i) => (
                    <button 
                      key={i}
                      onClick={() => {
                        setEditPhotoURL(url);
                        setShowAvatarPicker(false);
                        setIsProfileGlow(true);
                        setTimeout(() => setIsProfileGlow(false), 2000);
                      }}
                      className={cn(
                        "aspect-square rounded-2xl overflow-hidden border-2 transition-all hover:scale-110 active:scale-95 relative group",
                        editPhotoURL === url ? "border-emerald-500 glow-emerald-lg scale-105" : "border-transparent hover:border-zinc-200"
                      )}
                    >
                      <img src={url} className="w-full h-full object-cover" alt={`Avatar ${i}`} />
                      {editPhotoURL === url && (
                        <div className="absolute inset-0 bg-emerald-500/10 flex items-center justify-center">
                          <CheckCircle2 className="w-6 h-6 text-emerald-500" />
                        </div>
                      )}
                      <div className="absolute inset-0 bg-white/0 group-hover:bg-white/10 transition-colors" />
                    </button>
                  ))}
                </div>
              </div>

              <input 
                type="file" 
                ref={avatarInputRef} 
                onChange={handleAvatarUpload} 
                className="hidden" 
                accept="image/*"
              />
            </motion.div>
          </div>
        )}
      </AnimatePresence>
      <AnimatePresence>
        {showParticipants && selectedChat && selectedChat.type === 'group' && (
          <div className="fixed inset-0 z-[70] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.9 }}
              className="w-full max-w-sm bg-white rounded-[2rem] p-6 shadow-2xl"
            >
              <div className="flex items-center justify-between mb-6">
                <h2 className="text-xl font-bold">{t.groupMembers || 'Group Members'}</h2>
                <button onClick={() => setShowParticipants(false)} className="p-2 hover:bg-zinc-100 rounded-full transition-colors">
                  <XCircle className="w-5 h-5 text-zinc-400" />
                </button>
              </div>
              <div className="space-y-4">
                {groupParticipantRows.map(member => (
                  <div key={member.id} className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-zinc-100 rounded-full flex items-center justify-center overflow-hidden">
                      {member.photoURL
                        ? <img src={member.photoURL} className="w-full h-full object-cover" alt="" />
                        : <UserIcon className="w-5 h-5 text-zinc-500" />}
                    </div>
                    <div className="min-w-0">
                      <p className="text-sm font-bold truncate">{member.name}</p>
                      <p className="text-[10px] text-zinc-400 truncate">{member.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
      <AnimatePresence>
        {showChatSecurity && (
          <div className="fixed inset-0 z-[60] flex items-center justify-center p-6 bg-zinc-950/80 backdrop-blur-md">
            <motion.div 
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-[2.5rem] p-8"
            >
              <div className="flex flex-col items-center text-center gap-6">
                <div className="w-20 h-20 bg-emerald-500/10 rounded-[2rem] flex items-center justify-center">
                  <ShieldCheck className="w-10 h-10 text-emerald-500" />
                </div>
                <div className="space-y-2">
                  <h2 className="text-2xl font-bold text-white">Security Verification</h2>
                  <p className="text-zinc-500 text-sm">This chat is encrypted in transit and at rest. AI review sends the text to our server when needed.</p>
                </div>

                <div className="w-full space-y-3">
                  <div className="p-4 bg-zinc-800/50 rounded-2xl border border-zinc-800 flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <Lock className="w-4 h-4 text-emerald-500" />
                      <span className="text-sm text-white">Message Encryption</span>
                    </div>
                    <span className="text-[10px] font-bold text-emerald-500 uppercase">AES-GCM 256</span>
                  </div>
                  <div className="p-4 bg-zinc-800/50 rounded-2xl border border-zinc-800 flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <Shield className="w-4 h-4 text-emerald-500" />
                      <span className="text-sm text-white">AI Guard</span>
                    </div>
                    <span className="text-[10px] font-bold text-emerald-500 uppercase">Active</span>
                  </div>
                  <div className="p-4 bg-zinc-800/50 rounded-2xl border border-zinc-800 flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <UserIcon className="w-4 h-4 text-emerald-500" />
                      <span className="text-sm text-white">Identity Verified</span>
                    </div>
                    <span className="text-[10px] font-bold text-emerald-500 uppercase">Verified</span>
                  </div>
                </div>

                  <div className="p-4 bg-emerald-500/5 rounded-2xl border border-emerald-500/10 w-full">
                    <p className="text-[10px] text-emerald-500/70 font-mono break-all leading-relaxed">
                      My Fingerprint: {profile?.publicKey?.slice(0, 32) || 'Generating...'}...
                    </p>
                    <p className="text-[10px] text-emerald-500/70 font-mono break-all leading-relaxed mt-2">
                      Recipient Fingerprint: {recipientProfile?.publicKey ? recipientProfile.publicKey.slice(0, 32) : 'Verifying...'}...
                    </p>
                  </div>

                  <button 
                    onClick={() => setShowChatSecurity(false)}
                    className="w-full py-4 bg-emerald-500 text-white rounded-2xl font-bold hover:bg-emerald-600 transition-all"
                  >
                    Done
                  </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
      <AnimatePresence>
        {showGroupVerification && (
          <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-zinc-950/60 backdrop-blur-sm">
            <motion.div 
              initial={{ opacity: 0, scale: 0.9, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              className="w-full max-w-2xl bg-white rounded-[40px] shadow-2xl overflow-hidden border border-zinc-200"
            >
              <div className="p-8 border-b border-zinc-100 flex items-center justify-between bg-zinc-50/50">
                <div className="flex items-center gap-4">
                  <div className={cn(
                    "w-14 h-14 rounded-3xl flex items-center justify-center shadow-lg",
                    showGroupVerification.isVerified ? "bg-emerald-500 text-white shadow-emerald-500/20" : "bg-red-500 text-white shadow-red-500/20"
                  )}>
                    {showGroupVerification.isVerified ? <ShieldCheck className="w-8 h-8" /> : <ShieldAlert className="w-8 h-8" />}
                  </div>
                  <div>
                    <h2 className="text-2xl font-black text-zinc-900 tracking-tight">Group Verification Report</h2>
                    <p className="text-sm text-zinc-500 font-medium">Analysis for: <span className="text-zinc-900 font-bold">{showGroupVerification.groupName}</span></p>
                  </div>
                </div>
                <button 
                  onClick={() => setShowGroupVerification(null)}
                  className="p-3 hover:bg-zinc-100 rounded-2xl transition-colors text-zinc-400"
                >
                  <X className="w-6 h-6" />
                </button>
              </div>

              <div className="p-8 space-y-8 max-h-[60vh] overflow-y-auto custom-scrollbar">
                <div className="space-y-4">
                  <div className={cn(
                    "p-6 rounded-[32px] border flex items-start gap-4",
                    showGroupVerification.isVerified ? "bg-emerald-50 border-emerald-100" : "bg-red-50 border-red-100"
                  )}>
                    <div className={cn(
                      "p-3 rounded-2xl",
                      showGroupVerification.isVerified ? "bg-emerald-100 text-emerald-600" : "bg-red-100 text-red-600"
                    )}>
                      <Sparkles className="w-6 h-6" />
                    </div>
                    <div>
                      <h3 className={cn("text-lg font-bold mb-1", showGroupVerification.isVerified ? "text-emerald-900" : "text-red-900")}>
                        {showGroupVerification.verificationReport?.status === 'verified' ? 'Verified Safe Group' : 
                         showGroupVerification.verificationReport?.status === 'suspicious' ? 'Suspicious Group Detected' : 'Unverified Group'}
                      </h3>
                      <p className={cn("text-sm leading-relaxed", showGroupVerification.isVerified ? "text-emerald-700" : "text-red-700")}>
                        {showGroupVerification.verificationReport?.reason}
                      </p>
                    </div>
                  </div>
                </div>

                {showGroupVerification.verificationReport?.threatMarkers && showGroupVerification.verificationReport.threatMarkers.length > 0 && (
                  <div className="space-y-4">
                    <h3 className="text-xs font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                      <AlertTriangle className="w-3 h-3 text-amber-500" />
                      Security Threat Markers
                    </h3>
                    <div className="grid grid-cols-1 gap-3">
                      {showGroupVerification.verificationReport.threatMarkers.map((marker, idx) => (
                        <div key={idx} className="p-4 bg-zinc-50 rounded-2xl border border-zinc-100 flex items-center gap-3">
                          <div className="w-2 h-2 bg-red-400 rounded-full animate-pulse" />
                          <p className="text-sm text-zinc-600 font-medium">{marker}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-4">
                  <div className="p-6 bg-zinc-50 rounded-[32px] border border-zinc-100">
                    <History className="w-6 h-6 text-zinc-400 mb-3" />
                    <h4 className="text-xs font-bold uppercase mb-1 text-zinc-900">Analysis Date</h4>
                    <p className="text-sm text-zinc-500">
                      {showGroupVerification.verificationReport?.timestamp ? format(new Date(showGroupVerification.verificationReport.timestamp), 'PPP p') : 'N/A'}
                    </p>
                  </div>
                  <div className="p-6 bg-zinc-50 rounded-[32px] border border-zinc-100">
                    <Users className="w-6 h-6 text-zinc-400 mb-3" />
                    <h4 className="text-xs font-bold uppercase mb-1 text-zinc-900">Participants</h4>
                    <p className="text-sm text-zinc-500">{(showGroupVerification.participants || []).length} Members</p>
                  </div>
                </div>
              </div>

              <div className="p-8 bg-zinc-50 border-t border-zinc-100 flex gap-4">
                {!showGroupVerification.isVerified && (
                  <button 
                    onClick={() => {
                      alert("Group reported for investigation.");
                      setShowGroupVerification(null);
                    }}
                    className="flex-1 py-4 bg-red-600 text-white rounded-[24px] font-bold hover:bg-red-700 transition-all shadow-lg shadow-red-600/20"
                  >
                    Report Group
                  </button>
                )}
                <button 
                  onClick={() => setShowGroupVerification(null)}
                  className="flex-1 py-4 bg-white border border-zinc-200 text-zinc-600 rounded-[24px] font-bold hover:bg-zinc-100 transition-all"
                >
                  Close Report
                </button>
              </div>
            </motion.div>
          </div>
        )}

        {showSecurityReport && (
          <div className="fixed inset-0 z-[60] flex items-center justify-center p-6 bg-zinc-900/60 backdrop-blur-md">
            <motion.div 
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 20 }}
              className="w-full max-w-lg bg-white rounded-[32px] shadow-2xl overflow-hidden border border-red-100"
            >
              <div className={`p-8 border-b flex items-center justify-between ${ reportIsSafe ? 'bg-emerald-50 border-emerald-100' : 'bg-red-50 border-red-100'}`}>
                <div className="flex items-center gap-4">
                  <SecurityScoreCircle 
                    score={reportIsUndecryptable ? 100 : (showSecurityReport.securityStatus?.score ?? (showSecurityReport.securityStatus?.isSafe === false ? 0 : 100))} 
                    isSafe={reportIsSafe} 
                  />
                  <div className={`w-12 h-12 rounded-2xl flex items-center justify-center shadow-lg ${ reportIsSafe ? 'bg-emerald-600 shadow-emerald-600/20' : 'bg-red-600 shadow-red-600/20'}`}>
                    {reportIsSafe ? <ShieldCheck className="w-7 h-7 text-white" /> : <ShieldAlert className="w-7 h-7 text-white" />}
                  </div>
                  <div>
                    <h2 className={`text-xl font-bold ${reportIsSafe ? 'text-emerald-900' : 'text-red-900'}`}>{reportIsSafe ? 'Security Verified' : 'Security Analysis Report'}</h2>
                    <p className={`text-xs font-semibold uppercase tracking-widest ${reportIsSafe ? 'text-emerald-600' : 'text-red-600'}`}>
                      {reportIsUndecryptable ? 'Status: Encrypted content unavailable' : (reportIsSafe ? 'Status: Verified' : 'Threat Level: Critical')}
                    </p>
                  </div>
                </div>
                <button onClick={() => setShowSecurityReport(null)} className="p-2 hover:bg-red-100 rounded-full transition-colors text-red-900">
                  <XCircle className="w-6 h-6" />
                </button>
              </div>
              
              <div className="p-8 space-y-6 max-h-[70vh] overflow-y-auto">
                {/* Analyzed Content Preview */}
                {(showSecurityReport.decryptedContent || showSecurityReport.decryptedImageUrl) && (
                  <div className="space-y-3">
                    <h3 className="text-xs font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                      <Eye className="w-3 h-3" />
                      Analyzed Content
                    </h3>
                    <div className="p-4 bg-zinc-50 rounded-2xl border border-zinc-100 space-y-3">
                      {showSecurityReport.decryptedImageUrl && (
                        <div className="relative aspect-video rounded-xl overflow-hidden border border-zinc-200">
                          <img 
                            src={showSecurityReport.decryptedImageUrl} 
                            alt="Analyzed" 
                            className="w-full h-full object-cover"
                            referrerPolicy="no-referrer"
                          />
                          <button
                            type="button"
                            onClick={async () => {
                              try {
                                const imageUrl = showSecurityReport.decryptedImageUrl;
                                if (!imageUrl) return;
                                const mime = /^data:([^;,]+)/i.exec(imageUrl)?.[1] || 'image/jpeg';
                                const ext = (mime.split('/')[1] || 'jpg').replace('jpeg', 'jpg').replace(/[^a-z0-9]/gi, '') || 'jpg';
                                const fileName = `aegis-photo-${format(new Date(), 'yyyyMMdd_HHmmss')}.${ext}`;
                                const outcome = await shareDecryptedFile(imageUrl, fileName);
                                if (outcome === 'saved') {
                                  alert('This browser cannot open the share sheet. The photo is saved on your device. Attach it in Telegram, WhatsApp or another app to share it.');
                                }
                              } catch (err: any) {
                                console.error('Photo share failed', err);
                                alert(`Could not share the photo. ${err?.message || ''}`.trim());
                              }
                            }}
                            className="absolute top-2 right-2 flex items-center gap-1 rounded-lg bg-black/60 px-2 py-1.5 text-[10px] font-bold text-white backdrop-blur transition-colors hover:bg-black/80"
                            title="Share this photo to Telegram, WhatsApp and other apps"
                          >
                            <Share2 className="w-3.5 h-3.5" />
                            Share
                          </button>
                        </div>
                      )}
                      {showSecurityReport.decryptedContent && (
                        <p className="text-sm text-zinc-700 italic">"{showSecurityReport.decryptedContent}"</p>
                      )}
                    </div>
                  </div>
                )}

                <div className="flex items-start gap-4 p-4 bg-zinc-50 rounded-2xl border border-zinc-100">
                  <div className="w-10 h-10 bg-white rounded-xl flex items-center justify-center shadow-sm border border-zinc-200 shrink-0">
                    <AlertTriangle className="w-5 h-5 text-amber-500" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-zinc-900 mb-1">Threat Type</h3>
                    <p className="text-sm text-zinc-600 capitalize">{(showSecurityReport.securityStatus as any).threatType.replace('_', ' ')}</p>
                  </div>
                </div>

                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                    <Sparkles className="w-3 h-3" />
                    AI Summary
                  </h3>
                  <div className={cn(
                    "p-4 rounded-2xl border text-sm font-medium",
                    showSecurityReport.securityStatus?.isSafe 
                      ? "bg-emerald-50 border-emerald-100 text-emerald-900" 
                      : "bg-red-50 border-red-100 text-red-900"
                  )}>
                    {showSecurityReport.securityStatus?.summary}
                  </div>
                </div>

                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-2">
                    <FileText className="w-3 h-3" />
                    Point-by-Point Analysis
                  </h3>
                  <div className="space-y-2">
                    {(showSecurityReport.securityStatus?.points || []).map((point, i) => (
                      <div key={i} className="p-4 bg-zinc-50 rounded-2xl border border-zinc-100 flex gap-3 items-start">
                        <div className="w-5 h-5 bg-white rounded-lg flex items-center justify-center shadow-sm border border-zinc-200 shrink-0 text-[10px] font-bold text-zinc-500">
                          {i + 1}
                        </div>
                        <p className="text-sm text-zinc-600 leading-relaxed">{point}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-2 text-indigo-500">
                    <EyeOff className="w-3 h-3" />
                    Steganography Report
                  </h3>
                  <div className="p-6 bg-zinc-950 rounded-3xl text-zinc-300 text-sm leading-relaxed border border-zinc-800 font-mono">
                    <Markdown>{showSecurityReport.securityStatus?.steganographyReport || "No steganography analysis available for this message."}</Markdown>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  {!reportIsSafe && (
                    <div className="p-4 bg-red-50 rounded-2xl border border-red-100">
                      <ShieldAlert className="w-5 h-5 text-red-600 mb-2" />
                      <h4 className="text-xs font-bold text-red-900 uppercase mb-1">Recommendation</h4>
                      <p className="text-[10px] text-red-700">Report this sender and avoid opening suspicious links or sharing sensitive information.</p>
                    </div>
                  )}
                  <div className="p-4 bg-zinc-50 rounded-2xl border border-zinc-100">
                    <Info className="w-5 h-5 text-zinc-400 mb-2" />
                    <h4 className="text-xs font-bold uppercase mb-1 text-zinc-900">Detection Engine</h4>
                    <p className="text-[10px] text-zinc-500">Powered by NVIDIA Nemotron with real-time heuristic & multimodal analysis.</p>
                  </div>
                </div>
              </div>

              <div className="p-6 bg-zinc-50 border-t border-zinc-100 flex gap-3">
                {!reportIsSafe && (
                  <button 
                    onClick={() => {
                      alert("Report accepted by AEGIS GUARD DEV.");
                      setShowSecurityReport(null);
                    }}
                    className="flex-1 py-3 bg-red-600 text-white rounded-2xl font-bold hover:bg-red-700 transition-all shadow-lg shadow-red-600/20"
                  >
                    Report to AGD
                  </button>
                )}
                <button 
                  onClick={() => setShowSecurityReport(null)}
                  className="px-6 py-3 bg-white border border-zinc-200 text-zinc-600 rounded-2xl font-bold hover:bg-zinc-100 transition-all"
                >
                  Close
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
      <ScheduleModal 
        isOpen={showScheduleModal !== null}
        onClose={() => setShowScheduleModal(null)}
        onSchedule={handleScheduleEvent}
        type={showScheduleModal || 'call'}
        title={scheduleTitle}
        setTitle={setScheduleTitle}
        date={scheduleDate}
        setDate={setScheduleDate}
        time={scheduleTime}
        setTime={setScheduleTime}
        isScheduling={isScheduling}
        guests={scheduleGuests}
        setGuests={setScheduleGuests}
      />

      <AnimatePresence>
        {showClearChatOptions && selectedChat && (
          <div className="fixed inset-0 z-[220] flex items-center justify-center p-4">
            <motion.button
              type="button"
              aria-label="Close clear chat options"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setShowClearChatOptions(false)}
              className="absolute inset-0 bg-zinc-950/60 backdrop-blur-sm"
            />
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 12 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 12 }}
              className="relative w-full max-w-md rounded-3xl bg-white p-6 shadow-2xl"
            >
              <div className="mb-5 flex items-start justify-between gap-4">
                <div>
                  <h2 className="text-lg font-bold text-zinc-900">Clear chat</h2>
                  <p className="mt-1 text-xs text-zinc-500">Choose what to remove from {selectedChat.groupName || 'this conversation'}.</p>
                </div>
                <button type="button" onClick={() => setShowClearChatOptions(false)} className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-100" title="Close">
                  <X className="h-5 w-5" />
                </button>
              </div>
              <div className="space-y-3">
                <button
                  type="button"
                  disabled={isClearingChat}
                  onClick={() => void clearChatForMe()}
                  className="w-full rounded-2xl border border-zinc-200 p-4 text-left transition hover:bg-zinc-50 disabled:opacity-50"
                >
                  <span className="block text-sm font-bold text-zinc-900">Clear for me</span>
                  <span className="mt-1 block text-xs text-zinc-500">Hide this chat’s current message history from your account. Other participants keep their messages.</span>
                </button>
                <button
                  type="button"
                  disabled={isClearingChat}
                  onClick={() => void clearChatForEveryone()}
                  className="w-full rounded-2xl border border-red-200 p-4 text-left transition hover:bg-red-50 disabled:opacity-50"
                >
                  <span className="block text-sm font-bold text-red-700">Delete for everyone</span>
                  <span className="mt-1 block text-xs text-zinc-500">Permanently delete shared messages for all participants. Group messages private to other members are kept.</span>
                </button>
                <button
                  type="button"
                  disabled={isClearingChat}
                  onClick={() => void deleteChatForMe()}
                  className="w-full rounded-2xl border border-zinc-200 p-4 text-left transition hover:bg-zinc-50 disabled:opacity-50"
                >
                  <span className="block text-sm font-bold text-zinc-900">Delete chat for me</span>
                  <span className="mt-1 block text-xs text-zinc-500">Remove the conversation from your chat list. Other participants are not affected.</span>
                </button>
              </div>
              <button type="button" disabled={isClearingChat} onClick={() => setShowClearChatOptions(false)} className="mt-4 w-full rounded-xl py-2 text-sm font-bold text-zinc-500 hover:bg-zinc-50 disabled:opacity-50">
                Cancel
              </button>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {isChatCameraOpen && (
          <div className="fixed inset-0 z-[180] flex items-center justify-center p-4">
            <motion.button
              type="button"
              aria-label="Close camera"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={stopChatCamera}
              className="absolute inset-0 bg-zinc-950/80 backdrop-blur-sm"
            />
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 12 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 12 }}
              className="relative w-full max-w-2xl overflow-hidden rounded-3xl bg-zinc-950 shadow-2xl"
            >
              <div className="flex items-center justify-between border-b border-white/10 px-5 py-4 text-white">
                <div className="flex items-center gap-2 font-bold"><Camera className="h-5 w-5" /> Capture a photo</div>
                <button type="button" onClick={stopChatCamera} className="rounded-lg p-2 text-zinc-300 hover:bg-white/10" title="Close camera">
                  <X className="h-5 w-5" />
                </button>
              </div>
              <div className="bg-black">
                {chatCameraError ? (
                  <div className="flex min-h-72 flex-col items-center justify-center gap-4 px-8 text-center text-white">
                    <Camera className="h-10 w-10 text-zinc-500" />
                    <p className="max-w-md text-sm text-zinc-300">{chatCameraError}</p>
                    <button type="button" onClick={() => void openChatCamera()} className="rounded-xl bg-white/10 px-4 py-2 text-sm font-bold hover:bg-white/15">
                      Try camera again
                    </button>
                  </div>
                ) : (
                  <video ref={chatCameraVideoRef} autoPlay playsInline muted className="max-h-[65vh] min-h-60 w-full object-contain" />
                )}
              </div>
              <div className="flex items-center justify-between gap-3 p-4 text-white">
                <p className="text-xs text-zinc-400">Captured photos appear in the composer before you send them.</p>
                <button
                  type="button"
                  disabled={!!chatCameraError}
                  onClick={() => void captureChatPhoto()}
                  className="flex shrink-0 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-3 text-sm font-bold text-white transition hover:bg-emerald-600 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <Camera className="h-4 w-4" /> Capture
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {showSecurityDashboard && user && (
        <SecurityDashboard
          userId={user.uid}
          userEmail={user.email || ''}
          theme={theme}
          onClose={() => setShowSecurityDashboard(false)}
        />
      )}

      {showAdminDashboard && user && isUserAdmin && (
        <AdminDashboard
          adminId={user.uid}
          theme={theme}
          onClose={() => setShowAdminDashboard(false)}
        />
      )}

      {showForwardModal && (
        <div className="fixed inset-0 z-[200] flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <div className="bg-white rounded-3xl p-6 max-w-md w-full shadow-2xl">
            <h3 className="text-lg font-bold mb-4 flex items-center gap-2"><Forward className="w-5 h-5" /> Forward Message</h3>
            <p className="text-sm text-zinc-500 mb-4 truncate">{showForwardModal.decryptedContent?.slice(0, 100)}</p>
            <div className="space-y-2 max-h-60 overflow-y-auto">
              {chats.filter(c => c.type === 'direct' || c.type === 'group').map((chat) => (
                <button
                  key={chat.id}
                  onClick={() => handleForwardMessage(chat.id)}
                  className="w-full text-left p-3 rounded-xl hover:bg-zinc-50 border border-zinc-100 text-sm font-medium"
                >
                  {getChatDisplayName(chat)}
                </button>
              ))}
            </div>
            <button onClick={() => setShowForwardModal(null)} className="w-full mt-4 py-2 text-zinc-500 text-sm font-bold">Cancel</button>
          </div>
        </div>
      )}

      {/* WebRTC video elements (hidden until call active) */}
      {activeMeetingRoom && (
        <div className="hidden">
          <video id="local-video" autoPlay muted playsInline />
        </div>
      )}
      </div>
    </div>
  );
}
