import { auth } from '../firebase';
import type { LinkedDevice } from '../types';

function getBrowserInfo(): { name: string; platform: string } {
  const ua = navigator.userAgent;
  let browser = 'Unknown Browser';
  if (ua.includes('Chrome')) browser = 'Chrome';
  else if (ua.includes('Firefox')) browser = 'Firefox';
  else if (ua.includes('Safari')) browser = 'Safari';
  else if (ua.includes('Edge')) browser = 'Edge';
  const platform = navigator.platform || 'Unknown';
  return { name: browser, platform };
}

function getDeviceLabel(browser: string, platform: string): string {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'Android phone';
  if (/iPhone/i.test(ua)) return 'iPhone';
  if (/iPad/i.test(ua)) return 'iPad';
  return `${browser} (${platform})`;
}

async function getIdToken(): Promise<string> {
  const user = auth.currentUser;
  if (!user) throw new Error('Please sign in first.');
  return user.getIdToken();
}

async function deviceApi(path: string, init: RequestInit = {}) {
  const response = await fetch(`/api/link${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${await getIdToken()}`,
      ...(init.headers || {}),
    },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error: any = new Error(data.error || 'Device request failed.');
    error.code = data.code || '';
    error.status = response.status;
    throw error;
  }
  return data;
}

// Devices are saved and read through the server. This works even when the
// browser or phone cannot write to the database itself.
export class DeviceService {
  private static DEVICE_KEY = 'aegis_current_device_id';

  static getCurrentDeviceId(): string | null {
    return localStorage.getItem(this.DEVICE_KEY);
  }

  static clearCurrentDeviceId(): void {
    localStorage.removeItem(this.DEVICE_KEY);
  }

  static getOrCreateDeviceId(): string {
    let id = this.getCurrentDeviceId();
    if (!id) {
      const raw = (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function')
        ? crypto.randomUUID()
        : `${Date.now().toString(36)}${Math.random().toString(36).slice(2)}`;
      id = raw.replace(/[^a-zA-Z0-9]/g, '').slice(0, 24) || `dev${Date.now()}`;
      localStorage.setItem(this.DEVICE_KEY, id);
    }
    return id;
  }

  static async registerCurrentDevice(userId: string, publicKey: string): Promise<LinkedDevice> {
    const { name: browser, platform } = getBrowserInfo();
    const name = getDeviceLabel(browser, platform);
    const deviceId = this.getOrCreateDeviceId();

    await deviceApi('/device', {
      method: 'POST',
      body: JSON.stringify({ deviceId, name, browser, platform, publicKey }),
    });

    const now = new Date().toISOString();
    return {
      id: deviceId,
      userId,
      name,
      platform,
      browser,
      fingerprint: '',
      publicKey,
      verified: false,
      lastActive: now,
      isActive: true,
      createdAt: now,
    } as unknown as LinkedDevice;
  }

  static async verifyDevice(_userId: string, deviceId: string): Promise<void> {
    await deviceApi('/device/verify', {
      method: 'POST',
      body: JSON.stringify({ deviceId }),
    });
  }

  static async revokeDevice(_userId: string, deviceId: string): Promise<void> {
    await deviceApi('/device/revoke', {
      method: 'POST',
      body: JSON.stringify({ deviceId }),
    });
    if (this.getCurrentDeviceId() === deviceId) {
      this.clearCurrentDeviceId();
    }
  }

  static async listUserDevices(): Promise<LinkedDevice[]> {
    const data = await deviceApi('/devices');
    const devices = Array.isArray(data.devices) ? data.devices : [];
    return devices.map((device: any) => ({
      id: String(device.id || ''),
      userId: auth.currentUser?.uid || '',
      name: String(device.name || 'Unknown device'),
      browser: String(device.browser || ''),
      platform: String(device.platform || ''),
      ip: String(device.ip || ''),
      fingerprint: '',
      publicKey: '',
      verified: device.verified === true,
      isActive: device.isActive !== false,
      lastActive: device.lastActive,
      createdAt: device.lastActive,
    })) as unknown as LinkedDevice[];
  }

  /**
   * Loads the device list and loads it again every few seconds while the page
   * is visible. Returns a function that stops the updates.
   */
  static subscribeToUserDevices(
    _userId: string,
    callback: (devices: LinkedDevice[]) => void,
    onError?: (message: string) => void
  ): () => void {
    let stopped = false;
    const load = async () => {
      try {
        const devices = await this.listUserDevices();
        if (!stopped) callback(devices);
      } catch (error: any) {
        if (!stopped && onError) onError(String(error?.message || 'Could not load your devices.'));
        if (import.meta.env.DEV) console.warn('Could not load devices:', error);
      }
    };
    void load();
    const timer = window.setInterval(() => {
      if (!stopped && document.visibilityState === 'visible') void load();
    }, 4000);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }
}
