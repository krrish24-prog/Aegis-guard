import { GIFEncoder, quantize, applyPalette } from 'gifenc';

/**
 * Builds a small pack of animated cyber GIFs in the browser.
 * The GIFs are made locally, so the feature works with no API key and no
 * outside network call. Each GIF is a real animated .gif file.
 */
export interface GifItem {
  id: string;
  title: string;
  tags: string[];
  dataUrl: string;
  sizeKb: number;
}

type Painter = (ctx: CanvasRenderingContext2D, frame: number, frames: number, size: number) => void;

const MAX_GIF_BYTES = 190_000;
const VARIANTS: Array<{ size: number; frames: number }> = [
  { size: 176, frames: 16 },
  { size: 136, frames: 14 },
  { size: 112, frames: 10 },
];

const fill = (ctx: CanvasRenderingContext2D, size: number, color: string) => {
  ctx.fillStyle = color;
  ctx.fillRect(0, 0, size, size);
};

const bytesToBase64 = (bytes: Uint8Array): string => {
  let binary = '';
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return btoa(binary);
};

const encodeGif = (painter: Painter, size: number, frames: number): Uint8Array => {
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) throw new Error('Canvas is not available in this browser');

  const gif = GIFEncoder();
  const delay = 70;
  for (let frame = 0; frame < frames; frame += 1) {
    ctx.clearRect(0, 0, size, size);
    painter(ctx, frame, frames, size);
    const { data } = ctx.getImageData(0, 0, size, size);
    const palette = quantize(data, 128);
    const index = applyPalette(data, palette);
    gif.writeFrame(index, size, size, {
      palette,
      delay,
      ...(frame === 0 ? { repeat: 0 } : {}),
    });
  }
  gif.finish();
  return gif.bytes();
};

const buildGif = (painter: Painter): string => {
  let bytes = encodeGif(painter, VARIANTS[0].size, VARIANTS[0].frames);
  for (const variant of VARIANTS.slice(1)) {
    if (bytes.length <= MAX_GIF_BYTES) break;
    bytes = encodeGif(painter, variant.size, variant.frames);
  }
  return `data:image/gif;base64,${bytesToBase64(bytes)}`;
};

// ─── Scenes ─────────────────────────────────────────────────────────

const matrixRain: Painter = (ctx, frame, _frames, size) => {
  fill(ctx, size, '#04070a');
  const glyphs = 'アイウエオカキクケコサシスセソ01<>{}[]#$%&*+=';
  const columns = 13;
  const columnWidth = size / columns;
  ctx.font = `${Math.max(7, Math.round(size * 0.075))}px monospace`;
  ctx.textAlign = 'left';
  for (let column = 0; column < columns; column += 1) {
    const speed = 4 + ((column * 37) % 5);
    const head = ((frame * speed + column * 29) % (size + 120)) - 60;
    for (let step = 0; step < 8; step += 1) {
      const y = head - step * (size * 0.075);
      if (y < 0 || y > size) continue;
      ctx.globalAlpha = Math.max(0.05, 1 - step * 0.12);
      ctx.fillStyle = step === 0 ? '#d9ffe9' : '#22c55e';
      const glyph = glyphs[(column * 7 + step * 3 + frame) % glyphs.length];
      ctx.fillText(glyph, column * columnWidth + 2, y);
    }
  }
  ctx.globalAlpha = 1;
};

const glitchSignal: Painter = (ctx, frame, frames, size) => {
  fill(ctx, size, '#05070d');
  ctx.fillStyle = 'rgba(56,189,248,0.12)';
  for (let y = 0; y < size; y += 4) ctx.fillRect(0, y, size, 1);

  const shift = Math.sin((frame / frames) * Math.PI * 4) * size * 0.03;
  const fontSize = Math.round(size * 0.18);
  ctx.font = `bold ${fontSize}px monospace`;
  ctx.textAlign = 'center';
  const baseline = size * 0.58;
  ctx.globalAlpha = 0.9;
  ctx.fillStyle = '#ff0055';
  ctx.fillText('SIGNAL', size / 2 + shift, baseline);
  ctx.fillStyle = '#00e5ff';
  ctx.fillText('SIGNAL', size / 2 - shift, baseline);
  ctx.globalAlpha = 1;
  ctx.fillStyle = '#ffffff';
  ctx.fillText('SIGNAL', size / 2, baseline);

  for (let bar = 0; bar < 5; bar += 1) {
    const y = (frame * 41 + bar * 67) % size;
    const height = 2 + ((bar * 13 + frame * 7) % 8);
    ctx.fillStyle = bar % 2 ? 'rgba(0,229,255,0.55)' : 'rgba(255,0,85,0.5)';
    ctx.fillRect(bar % 2 ? 0 : size * 0.18, y, size * (0.45 + (bar % 3) * 0.15), height);
  }
  ctx.textAlign = 'left';
};

const radarSweep: Painter = (ctx, frame, frames, size) => {
  const center = size / 2;
  const radius = size * 0.4;
  fill(ctx, size, '#04120c');
  ctx.strokeStyle = 'rgba(16,185,129,0.35)';
  ctx.lineWidth = 1;
  for (let ring = 1; ring <= 3; ring += 1) {
    ctx.beginPath();
    ctx.arc(center, center, (radius * ring) / 3, 0, Math.PI * 2);
    ctx.stroke();
  }
  const angle = (frame / frames) * Math.PI * 2;
  for (let step = 0; step < 20; step += 1) {
    const spread = angle - step * 0.035;
    ctx.strokeStyle = `rgba(16,185,129,${Math.max(0, 0.55 - step * 0.028)})`;
    ctx.beginPath();
    ctx.moveTo(center, center);
    ctx.lineTo(center + Math.cos(spread) * radius, center + Math.sin(spread) * radius);
    ctx.stroke();
  }
  const blips = [
    { a: 0.8, r: 0.55 },
    { a: 2.9, r: 0.72 },
    { a: 4.6, r: 0.4 },
  ];
  blips.forEach((blip, index) => {
    const delta = Math.abs(((angle - blip.a) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2));
    const visible = delta < 1.1 ? 1 - delta / 1.1 : 0.15;
    ctx.globalAlpha = Math.max(0.15, visible);
    ctx.fillStyle = index === 1 ? '#fbbf24' : '#34d399';
    ctx.beginPath();
    ctx.arc(center + Math.cos(blip.a) * radius * blip.r, center + Math.sin(blip.a) * radius * blip.r, size * 0.018, 0, Math.PI * 2);
    ctx.fill();
  });
  ctx.globalAlpha = 1;
};

const shieldPulse: Painter = (ctx, frame, frames, size) => {
  fill(ctx, size, '#04100f');
  const center = size / 2;
  const progress = frame / frames;
  for (let ring = 0; ring < 3; ring += 1) {
    const spread = (progress + ring / 3) % 1;
    ctx.strokeStyle = `rgba(16,185,129,${0.5 * (1 - spread)})`;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(center, center, size * 0.2 + spread * size * 0.32, 0, Math.PI * 2);
    ctx.stroke();
  }
  const width = size * 0.19;
  const shield = new Path2D();
  shield.moveTo(center, center - width * 1.15);
  shield.lineTo(center + width * 0.92, center - width * 0.75);
  shield.lineTo(center + width * 0.78, center + width * 0.42);
  shield.lineTo(center, center + width * 1.15);
  shield.lineTo(center - width * 0.78, center + width * 0.42);
  shield.lineTo(center - width * 0.92, center - width * 0.75);
  shield.closePath();
  const glow = 0.55 + Math.sin(progress * Math.PI * 2) * 0.25;
  ctx.globalAlpha = glow;
  ctx.fillStyle = '#059669';
  ctx.fill(shield);
  ctx.globalAlpha = 1;
  ctx.strokeStyle = '#6ee7b7';
  ctx.lineWidth = 2;
  ctx.stroke(shield);
  ctx.strokeStyle = '#ecfdf5';
  ctx.lineWidth = Math.max(2, size * 0.022);
  ctx.lineCap = 'round';
  ctx.beginPath();
  ctx.moveTo(center - width * 0.42, center);
  ctx.lineTo(center - width * 0.08, center + width * 0.34);
  ctx.lineTo(center + width * 0.46, center - width * 0.36);
  ctx.stroke();
  ctx.lineCap = 'butt';
};

const terminalGrant: Painter = (ctx, frame, frames, size) => {
  fill(ctx, size, '#05070d');
  ctx.strokeStyle = 'rgba(52,211,153,0.35)';
  ctx.lineWidth = 1;
  ctx.strokeRect(size * 0.06, size * 0.1, size * 0.88, size * 0.8);
  ctx.fillStyle = 'rgba(52,211,153,0.18)';
  ctx.fillRect(size * 0.06, size * 0.1, size * 0.88, size * 0.1);
  ['#f87171', '#fbbf24', '#34d399'].forEach((color, index) => {
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(size * 0.11 + index * size * 0.055, size * 0.15, size * 0.014, 0, Math.PI * 2);
    ctx.fill();
  });
  const command = '> aegis --verify';
  const result = 'ACCESS GRANTED';
  const typed = Math.min(command.length, Math.floor((frame / frames) * (command.length + 8)));
  ctx.font = `${Math.max(7, Math.round(size * 0.075))}px monospace`;
  ctx.textAlign = 'left';
  ctx.fillStyle = '#7dd3fc';
  ctx.fillText(command.slice(0, typed), size * 0.09, size * 0.3);
  const showResult = typed >= command.length;
  if (showResult) {
    ctx.fillStyle = frame % 4 < 2 ? '#34d399' : '#a7f3d0';
    ctx.fillText(result, size * 0.09, size * 0.44);
  }
  ctx.fillStyle = '#34d399';
  if (frame % 4 < 2) ctx.fillRect(size * 0.09, size * 0.55, size * 0.34, 3);
};

const scanLaser: Painter = (ctx, frame, frames, size) => {
  fill(ctx, size, '#030a10');
  ctx.font = `bold ${Math.round(size * 0.15)}px monospace`;
  ctx.textAlign = 'center';
  ctx.fillStyle = 'rgba(148,163,184,0.45)';
  ctx.fillText('SECURE', size / 2, size * 0.56);
  const y = size * 0.28 + (frame / frames) * size * 0.44;
  const gradient = ctx.createLinearGradient(0, y - size * 0.16, 0, y + size * 0.16);
  gradient.addColorStop(0, 'rgba(34,211,238,0)');
  gradient.addColorStop(0.5, 'rgba(34,211,238,0.5)');
  gradient.addColorStop(1, 'rgba(34,211,238,0)');
  ctx.fillStyle = gradient;
  ctx.fillRect(0, y - size * 0.16, size, size * 0.32);
  ctx.fillStyle = '#e0fbff';
  ctx.fillRect(0, y - 1, size, 2);
  ctx.save();
  ctx.beginPath();
  ctx.rect(0, 0, size, y);
  ctx.clip();
  ctx.fillStyle = '#67e8f9';
  ctx.fillText('SECURE', size / 2, size * 0.56);
  ctx.restore();
  ctx.textAlign = 'left';
};

const neonWaves: Painter = (ctx, frame, frames, size) => {
  const sky = ctx.createLinearGradient(0, 0, 0, size);
  sky.addColorStop(0, '#140026');
  sky.addColorStop(1, '#05010f');
  ctx.fillStyle = sky;
  ctx.fillRect(0, 0, size, size);
  const phase = (frame / frames) * Math.PI * 2;
  for (let line = 0; line < 5; line += 1) {
    ctx.strokeStyle = line % 2 ? 'rgba(236,72,153,0.85)' : 'rgba(34,211,238,0.85)';
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    for (let x = 0; x <= size; x += 4) {
      const y = size * (0.45 + line * 0.07) + Math.sin(x * 0.045 + phase + line) * size * 0.06;
      if (x === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }
  ctx.strokeStyle = 'rgba(148,163,184,0.35)';
  ctx.lineWidth = 1;
  for (let row = 0; row < 6; row += 1) {
    const y = size * 0.66 + row * row * 2.2;
    if (y < size) ctx.beginPath(), ctx.moveTo(0, y), ctx.lineTo(size, y), ctx.stroke();
  }
};

const starBurst: Painter = (ctx, frame, frames, size) => {
  fill(ctx, size, '#0a0418');
  const center = size / 2;
  const spin = (frame / frames) * Math.PI * 2;
  const colors = ['#fde68a', '#f472b6', '#67e8f9', '#a78bfa'];
  ctx.lineCap = 'round';
  for (let ray = 0; ray < 24; ray += 1) {
    const angle = spin + (ray / 24) * Math.PI * 2;
    const length = size * (0.2 + 0.16 * Math.abs(Math.sin(spin * 2 + ray)));
    ctx.strokeStyle = colors[ray % colors.length];
    ctx.lineWidth = ray % 3 === 0 ? 2.4 : 1.2;
    ctx.beginPath();
    ctx.moveTo(center, center);
    ctx.lineTo(center + Math.cos(angle) * length, center + Math.sin(angle) * length);
    ctx.stroke();
  }
  ctx.fillStyle = '#fff7ed';
  ctx.beginPath();
  ctx.arc(center, center, size * 0.05, 0, Math.PI * 2);
  ctx.fill();
  ctx.lineCap = 'butt';
};

const SCENES: Array<{ id: string; title: string; tags: string[]; painter: Painter }> = [
  { id: 'matrix', title: 'Matrix rain', tags: ['cyber', 'hacker', 'code', 'cool'], painter: matrixRain },
  { id: 'glitch', title: 'Signal glitch', tags: ['cyber', 'glitch', 'cool'], painter: glitchSignal },
  { id: 'radar', title: 'Tracking radar', tags: ['cyber', 'scanner', 'alert'], painter: radarSweep },
  { id: 'shield', title: 'Shield pulse', tags: ['shield', 'secure', 'cool'], painter: shieldPulse },
  { id: 'terminal', title: 'Access granted', tags: ['hacker', 'code', 'terminal', 'cool'], painter: terminalGrant },
  { id: 'laser', title: 'Security scan', tags: ['scanner', 'secure', 'alert'], painter: scanLaser },
  { id: 'waves', title: 'Neon waves', tags: ['cool', 'party', 'neon'], painter: neonWaves },
  { id: 'stars', title: 'Star burst', tags: ['party', 'celebrate', 'cool'], painter: starBurst },
];

let cachedPack: GifItem[] | null = null;
let pendingPack: Promise<GifItem[]> | null = null;

export function getGifPack(): Promise<GifItem[]> {
  if (cachedPack) return Promise.resolve(cachedPack);
  if (pendingPack) return pendingPack;
  pendingPack = new Promise<GifItem[]>((resolve, reject) => {
    // Let the panel paint its loading state before the CPU work starts.
    window.setTimeout(() => {
      try {
        const items = SCENES.map(scene => {
          const dataUrl = buildGif(scene.painter);
          return {
            id: scene.id,
            title: scene.title,
            tags: scene.tags,
            dataUrl,
            sizeKb: Math.round((dataUrl.length * 3 / 4) / 1024),
          };
        });
        cachedPack = items;
        resolve(items);
      } catch (error) {
        pendingPack = null;
        reject(error);
      }
    }, 60);
  });
  return pendingPack;
}

export const GIF_CATEGORIES = ['All', 'Cyber', 'Hacker', 'Scanner', 'Party'];
