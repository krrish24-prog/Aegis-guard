import { db } from "../firebase";
import { doc, setDoc, updateDoc, getDoc, collection, query, where, onSnapshot, serverTimestamp, Timestamp } from "firebase/firestore";

export type PresenceAudience = 'everyone' | 'contacts' | 'nobody';

export interface ContactStatus {
  uid: string;
  email?: string;
  displayName?: string;
  photoURL?: string;
  online: boolean;
  lastSeen: Timestamp | null;
  currentStatus?: string; // "Available", "Busy", "Away", etc.
  statusColor?: string; // hex color for status indicator
  /** True when the contact's Last Seen setting hides presence from you. */
  hidden?: boolean;
}

export class ContactStatusService {
  /** Cached answer to "does this user have me as a contact?" */
  private static contactCache = new Map<string, boolean>();

  /**
   * Update current user's online status and profile in real-time
   */
  static async updateUserOnlineStatus(userId: string, online: boolean, statusMessage?: string) {
    try {
      const userRef = doc(db, 'users_public', userId);
      await updateDoc(userRef, {
        online,
        lastSeen: online ? null : serverTimestamp(),
        currentStatus: online ? 'Online' : (statusMessage || 'Away'),
        statusUpdatedAt: serverTimestamp()
      });
    } catch (error) {
      console.error("Failed to update user online status:", error);
    }
  }

  /**
   * True when the viewer is allowed to see this user's presence.
   * "nobody" hides it from all. "contacts" needs the viewer in the list.
   */
  private static async canSeePresence(targetId: string, viewerUid: string | undefined, audience: PresenceAudience): Promise<boolean> {
    if (audience === 'everyone') return true;
    if (audience === 'nobody') return false;
    if (!viewerUid) return false;

    const cacheKey = `${targetId}::${viewerUid}`;
    const cached = this.contactCache.get(cacheKey);
    if (cached !== undefined) return cached;

    try {
      const direct = await getDoc(doc(db, 'users', targetId, 'contacts', viewerUid));
      if (direct.exists()) {
        this.contactCache.set(cacheKey, true);
        return true;
      }
      const byUid = await getDoc(doc(db, 'users', targetId, 'contacts', 'reciprocal_' + viewerUid));
      const allowed = byUid.exists();
      this.contactCache.set(cacheKey, allowed);
      return allowed;
    } catch (error) {
      console.warn('Could not check contact visibility, hiding presence:', error);
      return false;
    }
  }

  /**
   * Listen to a contact's live status and presence.
   * viewerUid is the signed-in user; it decides the "contacts" audience.
   */
  static subscribeToContactStatus(
    userId: string,
    onStatusChange: (status: ContactStatus) => void,
    viewerUid?: string
  ): () => void {
    const userRef = doc(db, 'users_public', userId);

    const unsubscribe = onSnapshot(userRef, async (doc) => {
      if (!doc.exists()) return;
      const data = doc.data();
      const audience: PresenceAudience = data.presenceAudience || 'everyone';
      const visible = await this.canSeePresence(userId, viewerUid, audience);

      onStatusChange({
        uid: userId,
        email: data.email,
        displayName: data.displayName,
        photoURL: data.photoURL,
        online: visible ? Boolean(data.online) : false,
        lastSeen: visible ? (data.lastSeen || null) : null,
        currentStatus: visible ? (data.currentStatus || 'Away') : 'Last seen hidden',
        statusColor: visible ? (data.statusColor || '#gray') : '#a1a1aa',
        hidden: !visible
      });
    }, (error) => {
      console.error("Error subscribing to contact status:", error);
    });

    return unsubscribe;
  }

  /**
   * Subscribe to multiple contacts' status updates (for sidebar)
   */
  static subscribeToContactsStatus(
    contactIds: string[],
    onStatusesChange: (statuses: Map<string, ContactStatus>) => void,
    viewerUid?: string
  ): () => void {
    const unsubscribers: (() => void)[] = [];
    const statusMap = new Map<string, ContactStatus>();

    contactIds.forEach(contactId => {
      const unsub = this.subscribeToContactStatus(contactId, (status) => {
        statusMap.set(contactId, status);
        onStatusesChange(new Map(statusMap)); // Create new map instance to trigger React updates
      }, viewerUid);
      unsubscribers.push(unsub);
    });

    // Return cleanup function
    return () => {
      unsubscribers.forEach(unsub => unsub());
    };
  }

  /**
   * Set custom status message
   */
  static async setCustomStatus(userId: string, status: string, color?: string) {
    try {
      const userRef = doc(db, 'users_public', userId);
      await updateDoc(userRef, {
        currentStatus: status,
        statusColor: color || '#10b981',
        statusUpdatedAt: serverTimestamp()
      });
    } catch (error) {
      console.error("Failed to set custom status:", error);
    }
  }

  /**
   * Get last seen timestamp of a contact
   */
  static formatLastSeen(lastSeen: Timestamp | null): string {
    if (!lastSeen) return 'Online';

    const now = Date.now();
    const lastSeenMs = lastSeen.toMillis();
    const diffMs = now - lastSeenMs;

    if (diffMs < 60000) return 'Just now';
    if (diffMs < 3600000) return `${Math.floor(diffMs / 60000)}m ago`;
    if (diffMs < 86400000) return `${Math.floor(diffMs / 3600000)}h ago`;
    if (diffMs < 604800000) return `${Math.floor(diffMs / 86400000)}d ago`;

    return 'Long ago';
  }
}
