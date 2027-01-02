import React, { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import { X, Camera } from 'lucide-react';

interface QrScannerProps {
  onResult: (text: string) => void;
  onClose: () => void;
}

/**
 * Opens the phone camera inside the app and reads a QR code. The scan happens
 * in the app, so no browser or outside camera app is needed.
 */
export default function QrScanner({ onResult, onClose }: QrScannerProps) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const doneRef = useRef(false);
  const onResultRef = useRef(onResult);
  onResultRef.current = onResult;

  useEffect(() => {
    let stream: MediaStream | null = null;
    let timer: number | null = null;
    let stopped = false;

    const stop = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
      stream?.getTracks().forEach(track => track.stop());
      stream = null;
    };

    const scanFrame = () => {
      const video = videoRef.current;
      if (!video || stopped || doneRef.current) return;
      if (video.readyState < 2 || !video.videoWidth || !video.videoHeight) return;
      const canvas = canvasRef.current || document.createElement('canvas');
      canvasRef.current = canvas;
      const maxSide = 640;
      const scale = Math.min(1, maxSide / Math.max(video.videoWidth, video.videoHeight));
      const w = Math.max(1, Math.round(video.videoWidth * scale));
      const h = Math.max(1, Math.round(video.videoHeight * scale));
      if (canvas.width !== w) canvas.width = w;
      if (canvas.height !== h) canvas.height = h;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) return;
      ctx.drawImage(video, 0, 0, w, h);
      try {
        const image = ctx.getImageData(0, 0, w, h);
        const found = jsQR(image.data, w, h, { inversionAttempts: 'attemptBoth' });
        if (found?.data) {
          doneRef.current = true;
          stop();
          onResultRef.current(found.data);
        }
      } catch {
        // The frame was not ready. Try the next one.
      }
    };

    const start = async () => {
      try {
        if (!navigator.mediaDevices?.getUserMedia) {
          setError('This browser cannot open the camera. Use the phone app or a newer browser.');
          return;
        }
        stream = await navigator.mediaDevices.getUserMedia({
          audio: false,
          video: {
            facingMode: { ideal: 'environment' },
            width: { ideal: 1280 },
            height: { ideal: 720 },
          },
        });
        if (stopped) {
          stop();
          return;
        }
        const video = videoRef.current;
        if (!video) return;
        video.srcObject = stream;
        await video.play().catch(() => undefined);
        setReady(true);
        timer = window.setInterval(scanFrame, 220);
      } catch (err: any) {
        const name = String(err?.name || '');
        if (name === 'NotAllowedError' || name === 'SecurityError') {
          setError('Camera access is blocked. Allow the camera for Aegis Guard in the phone settings, then try again.');
        } else if (name === 'NotFoundError' || name === 'OverconstrainedError') {
          setError('No camera was found on this device.');
        } else {
          setError('Could not open the camera. Close other apps that use the camera, then try again.');
        }
      }
    };

    void start();
    return () => {
      stopped = true;
      stop();
    };
  }, []);

  return (
    <div className="fixed inset-0 z-[300] bg-black/90 flex items-center justify-center p-4">
      <div className="w-full max-w-sm bg-zinc-950 border border-zinc-800 rounded-3xl overflow-hidden shadow-2xl text-white">
        <div className="flex items-center justify-between px-5 py-4 border-b border-zinc-800">
          <div className="flex items-center gap-2">
            <Camera className="w-5 h-5 text-emerald-400" />
            <h3 className="text-base font-bold">Scan QR code</h3>
          </div>
          <button
            onClick={onClose}
            aria-label="Close scanner"
            className="p-2 rounded-xl text-zinc-400 hover:text-white hover:bg-white/10"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="relative aspect-square bg-black">
          <video
            ref={videoRef}
            className="absolute inset-0 w-full h-full object-cover"
            muted
            playsInline
            autoPlay
          />
          {!error && (
            <div className="absolute inset-0 pointer-events-none flex items-center justify-center">
              <div className="w-3/5 aspect-square rounded-2xl border-2 border-emerald-400/80 shadow-[0_0_0_9999px_rgba(0,0,0,0.35)]" />
            </div>
          )}
          {!ready && !error && (
            <div className="absolute inset-0 flex items-center justify-center">
              <span className="w-6 h-6 rounded-full border-2 border-emerald-400 border-t-transparent animate-spin" />
            </div>
          )}
          {error && (
            <div className="absolute inset-0 flex items-center justify-center p-6 text-center">
              <p className="text-sm font-bold text-red-300">{error}</p>
            </div>
          )}
        </div>

        <div className="px-5 py-4 text-center">
          <p className="text-xs text-zinc-400">
            Point the camera at the QR code on the other device. It links by itself after one scan.
          </p>
        </div>
      </div>
    </div>
  );
}
