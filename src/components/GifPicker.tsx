import React, { useEffect, useMemo, useState } from 'react';
import { Film, Loader2, Search, X } from 'lucide-react';
import { getGifPack, GIF_CATEGORIES, type GifItem } from '../services/gifPackService';

interface GifPickerProps {
  theme: 'light' | 'dark' | 'glow';
  onSelect: (dataUrl: string, title: string) => void;
  onClose: () => void;
}

export default function GifPicker({ theme, onSelect, onClose }: GifPickerProps) {
  const [items, setItems] = useState<GifItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('All');

  useEffect(() => {
    let active = true;
    getGifPack()
      .then(pack => { if (active) setItems(pack); })
      .catch(err => {
        console.error('Could not build the GIF pack:', err);
        if (active) setError('Could not build the GIF pack on this device.');
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return items.filter(item => {
      const inCategory = category === 'All' || item.tags.some(tag => tag.toLowerCase() === category.toLowerCase());
      if (!inCategory) return false;
      if (!needle) return true;
      return item.title.toLowerCase().includes(needle) || item.tags.some(tag => tag.includes(needle));
    });
  }, [items, category, query]);

  const shell = theme === 'glow'
    ? 'bg-emerald-950 border-emerald-500/30 text-white'
    : theme === 'dark' ? 'bg-zinc-900 border-zinc-700 text-white' : 'bg-white border-zinc-200 text-zinc-900';
  const chipBase = 'px-3 py-1 rounded-full text-[10px] font-bold uppercase tracking-wider transition-colors';
  const chipOn = theme === 'light' ? 'bg-emerald-500 text-white' : 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40';
  const chipOff = theme === 'light' ? 'bg-zinc-100 text-zinc-500 hover:bg-zinc-200' : 'bg-white/5 text-zinc-400 hover:bg-white/10';

  return (
    <div className={`rounded-2xl border p-3 shadow-xl ${shell}`}>
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-widest opacity-70">
          <Film className="h-3.5 w-3.5" /> Cyber GIF pack
        </span>
        <button type="button" onClick={onClose} className="opacity-50 hover:opacity-100" title="Close GIF panel">
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="mb-2 flex items-center gap-2">
        <div className={`flex flex-1 items-center gap-2 rounded-xl px-2 py-1.5 ${theme === 'light' ? 'bg-zinc-100' : 'bg-white/5'}`}>
          <Search className="h-3.5 w-3.5 opacity-50" />
          <input
            type="text"
            value={query}
            onChange={event => setQuery(event.target.value)}
            placeholder="Search GIFs: matrix, clap, alert…"
            className="w-full bg-transparent text-xs outline-none placeholder:opacity-50"
          />
        </div>
      </div>

      <div className="mb-2 flex flex-wrap gap-1">
        {GIF_CATEGORIES.map(name => (
          <button
            key={name}
            type="button"
            onClick={() => setCategory(name)}
            className={`${chipBase} ${category === name ? chipOn : chipOff}`}
          >
            {name}
          </button>
        ))}
      </div>

      {loading && (
        <div className="flex h-32 items-center justify-center gap-2 text-xs opacity-70">
          <Loader2 className="h-4 w-4 animate-spin" /> Making animated GIFs…
        </div>
      )}

      {error && !loading && <p className="py-6 text-center text-xs text-red-500">{error}</p>}

      {!loading && !error && (
        <div className="grid max-h-56 grid-cols-3 gap-2 overflow-y-auto sm:grid-cols-4">
          {visible.map(item => (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.dataUrl, item.title)}
              className="group relative aspect-square overflow-hidden rounded-xl border border-black/10 bg-black/20 transition-transform hover:scale-[1.03]"
              title={`${item.title} · ${item.sizeKb} KB`}
            >
              <img src={item.dataUrl} alt={item.title} className="h-full w-full object-cover" loading="lazy" />
              <span className="absolute inset-x-0 bottom-0 truncate bg-black/60 px-1.5 py-1 text-[9px] font-bold text-white">
                {item.title}
              </span>
            </button>
          ))}
          {!visible.length && (
            <p className="col-span-full py-6 text-center text-xs opacity-60">No GIF matches that word.</p>
          )}
        </div>
      )}

      <p className="mt-2 text-[10px] opacity-50">GIFs are made on your device, then encrypted and sent like a photo.</p>
    </div>
  );
}
