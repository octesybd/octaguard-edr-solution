import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ArrowUp, Music2, Radar, Sparkles, Volume2, VolumeX } from 'lucide-react';
import { playUiSound } from '../lib/audio';

interface FloatingUtilitiesProps {
  soundEnabled: boolean;
  ambientEnabled: boolean;
  volume: number;
  bgFxEnabled: boolean;
  onToggleSound: () => void;
  onToggleAmbient: () => void;
  onChangeVolume: (vol: number) => void;
  onToggleBgFx: () => void;
}

/**
 * Fixed far bottom-right utility cluster:
 * 1. Scroll-triggered Go-to-Top button with live circular scroll progress ring.
 * 2. Always-fixed Sound & Ambient Music toggle with animated equalizer bars and
 *    hover mini-controls (ambient music, UI sound effects, master volume).
 */
export function FloatingUtilities({
  soundEnabled,
  ambientEnabled,
  volume,
  bgFxEnabled,
  onToggleSound,
  onToggleAmbient,
  onChangeVolume,
  onToggleBgFx,
}: FloatingUtilitiesProps) {
  const [showTop, setShowTop] = useState(false);
  const [scrollPct, setScrollPct] = useState(0);
  const [menuOpen, setMenuOpen] = useState(false);
  const closeTimerRef = useRef<number | null>(null);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    const computeScroll = () => {
      const y = window.scrollY || document.documentElement.scrollTop || 0;
      const docHeight =
        Math.max(document.documentElement.scrollHeight, document.body.scrollHeight) -
        window.innerHeight;
      setShowTop(y > 220);
      setScrollPct(docHeight > 0 ? Math.min(1, Math.max(0, y / docHeight)) : 0);
      rafRef.current = null;
    };

    const onScroll = () => {
      if (rafRef.current !== null) return;
      rafRef.current = window.requestAnimationFrame(computeScroll);
    };

    computeScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
      if (rafRef.current !== null) window.cancelAnimationFrame(rafRef.current);
    };
  }, []);

  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current);
    };
  }, []);

  const openMenu = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    setMenuOpen(true);
  };

  const scheduleClose = () => {
    if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current);
    closeTimerRef.current = window.setTimeout(() => setMenuOpen(false), 180);
  };

  const isAnyAudioOn = soundEnabled || ambientEnabled;
  const ringRadius = 19;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringOffset = ringCircumference * (1 - scrollPct);

  const handleGoTop = () => {
    if (soundEnabled) playUiSound('scroll');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handlePrimaryAudioClick = () => {
    if (isAnyAudioOn) {
      // Turn both off cleanly with one click
      if (soundEnabled) onToggleSound();
      if (ambientEnabled) onToggleAmbient();
    } else {
      // Turn both UI effects & ambient synth ON cleanly
      onToggleSound();
      onToggleAmbient();
    }
  };

  return (
    <div
      className="fixed bottom-4 right-4 z-40 flex flex-col items-center gap-2.5 no-print"
      aria-label="Quick utilities"
    >
      {/* Scroll-triggered Go to Top button with live progress ring */}
      <AnimatePresence>
        {showTop && (
          <motion.button
            type="button"
            initial={{ opacity: 0, y: 14, scale: 0.8 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 10, scale: 0.82 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            onClick={handleGoTop}
            onPointerEnter={() => {
              if (soundEnabled) playUiSound('hover');
            }}
            aria-label="Go to top"
            title={`Go to top (${Math.round(scrollPct * 100)}%)`}
            className="group relative w-11 h-11 rounded-full flex items-center justify-center bg-white/92 dark:bg-[#12101C]/92 border border-slate-200/90 dark:border-[#262238] backdrop-blur-xl shadow-lg shadow-black/20 dark:shadow-black/60 hover:border-[#8B5CF6] hover:-translate-y-0.5 active:scale-95 transition-all cursor-pointer"
          >
            <svg
              className="absolute inset-0 w-11 h-11 -rotate-90 pointer-events-none"
              viewBox="0 0 44 44"
              aria-hidden="true"
            >
              <circle
                cx="22"
                cy="22"
                r={ringRadius}
                fill="none"
                stroke="rgba(148,163,184,0.18)"
                strokeWidth="2.2"
              />
              <circle
                cx="22"
                cy="22"
                r={ringRadius}
                fill="none"
                stroke="#8B5CF6"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeDasharray={ringCircumference}
                strokeDashoffset={ringOffset}
                className="transition-[stroke-dashoffset] duration-100"
              />
            </svg>
            <ArrowUp className="relative z-10 w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA] group-hover:-translate-y-0.5 transition-transform" />
          </motion.button>
        )}
      </AnimatePresence>

      {/* Fixed Bottom-Right Sound & Ambient Music Control */}
      <div
        className="relative"
        onPointerEnter={openMenu}
        onPointerLeave={scheduleClose}
      >
        <AnimatePresence>
          {menuOpen && (
            <motion.div
              initial={{ opacity: 0, y: 8, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 6, scale: 0.97, transition: { duration: 0.1 } }}
              transition={{ duration: 0.15, ease: [0.16, 1, 0.3, 1] }}
              onPointerEnter={openMenu}
              onPointerLeave={scheduleClose}
              className="absolute bottom-full right-0 pb-2.5 w-60 z-50"
            >
              <div className="rounded-2xl border border-slate-200 dark:border-[#262238] bg-white/96 dark:bg-[#12101C]/96 backdrop-blur-2xl shadow-2xl p-3 space-y-2.5">
                <div className="flex items-center justify-between border-b border-slate-100 dark:border-[#262238]/80 pb-2">
                  <span className="font-display text-xs font-bold text-slate-900 dark:text-[#F3F2F8]">
                    Ambience &amp; Audio
                  </span>
                  <span
                    className={`font-mono text-[10px] font-semibold ${
                      isAnyAudioOn ? 'text-[#8B5CF6] dark:text-[#A78BFA]' : 'text-slate-400 dark:text-[#948FA8]'
                    }`}
                  >
                    {isAnyAudioOn ? 'ACTIVE' : 'MUTED'}
                  </span>
                </div>

                {/* Ambient Music Toggle */}
                <button
                  type="button"
                  onClick={onToggleAmbient}
                  className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                    ambientEnabled
                      ? 'border-[#6366F1]/45 bg-[#6366F1]/10 text-[#4F46E5] dark:text-[#818CF8]'
                      : 'border-slate-200 dark:border-[#262238] hover:bg-slate-50 dark:hover:bg-[#09080F] text-slate-700 dark:text-[#F3F2F8]'
                  }`}
                >
                  <span className="inline-flex items-center gap-2 text-[11.5px] font-semibold">
                    <Music2 className={`w-3.5 h-3.5 ${ambientEnabled ? 'text-[#6366F1] icon-anim-pulse' : 'text-slate-400'}`} />
                    Ambient Music
                  </span>
                  <span className="font-mono text-[10px] font-bold">
                    {ambientEnabled ? 'ON' : 'OFF'}
                  </span>
                </button>

                {/* UI Sound Effects Toggle */}
                <button
                  type="button"
                  onClick={onToggleSound}
                  className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                    soundEnabled
                      ? 'border-[#8B5CF6]/45 bg-[#8B5CF6]/12 text-[#7C3AED] dark:text-[#A78BFA]'
                      : 'border-slate-200 dark:border-[#262238] hover:bg-slate-50 dark:hover:bg-[#09080F] text-slate-700 dark:text-[#F3F2F8]'
                  }`}
                >
                  <span className="inline-flex items-center gap-2 text-[11.5px] font-semibold">
                    <Sparkles className={`w-3.5 h-3.5 ${soundEnabled ? 'text-[#8B5CF6] icon-anim-float' : 'text-slate-400'}`} />
                    Sound Effects
                  </span>
                  <span className="font-mono text-[10px] font-bold">
                    {soundEnabled ? 'ON' : 'OFF'}
                  </span>
                </button>

                {/* Live EDR Backdrop Toggle */}
                <button
                  type="button"
                  onClick={onToggleBgFx}
                  className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                    bgFxEnabled
                      ? 'border-[#6366F1]/45 bg-[#6366F1]/12 text-[#4F46E5] dark:text-[#818CF8]'
                      : 'border-slate-200 dark:border-[#262238] hover:bg-slate-50 dark:hover:bg-[#09080F] text-slate-700 dark:text-[#F3F2F8]'
                  }`}
                >
                  <span className="inline-flex items-center gap-2 text-[11.5px] font-semibold">
                    <Radar className={`w-3.5 h-3.5 ${bgFxEnabled ? 'text-[#818CF8] icon-anim-spin' : 'text-slate-400'}`} />
                    Live Backdrop
                  </span>
                  <span className="font-mono text-[10px] font-bold">
                    {bgFxEnabled ? 'ON' : 'OFF'}
                  </span>
                </button>

                {/* Master Volume Slider */}
                <div className="pt-1 space-y-1">
                  <div className="flex items-center justify-between text-[10.5px] text-slate-500 dark:text-[#948FA8]">
                    <span>Volume</span>
                    <span className="font-mono tabular-nums">{Math.round(volume * 100)}%</span>
                  </div>
                  <input
                    type="range"
                    min={0}
                    max={100}
                    step={5}
                    value={Math.round(volume * 100)}
                    onChange={(e) => onChangeVolume(Number(e.target.value) / 100)}
                    aria-label="Master audio volume"
                    className="w-full h-1.5 rounded-full accent-[#8B5CF6] bg-slate-200 dark:bg-[#262238] cursor-pointer"
                  />
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        <button
          type="button"
          onClick={handlePrimaryAudioClick}
          aria-label={isAnyAudioOn ? 'Mute sound and ambient music' : 'Enable sound and ambient music'}
          title={isAnyAudioOn ? 'Audio ON — click to mute (hover for mixer)' : 'Audio OFF — click to enable (hover for mixer)'}
          className={`relative w-11 h-11 rounded-full flex items-center justify-center border backdrop-blur-xl shadow-lg shadow-black/20 dark:shadow-black/60 transition-all duration-150 cursor-pointer hover:scale-105 active:scale-95 ${
            isAnyAudioOn
              ? 'border-[#8B5CF6]/65 bg-gradient-to-br from-[#8B5CF6]/24 to-[#6366F1]/18 text-[#8B5CF6] dark:text-[#A78BFA]'
              : 'border-slate-200/90 dark:border-[#262238] bg-white/92 dark:bg-[#12101C]/92 text-slate-500 dark:text-[#948FA8] hover:border-[#8B5CF6]/50 hover:text-[#8B5CF6]'
          }`}
        >
          {ambientEnabled ? (
            <span className="flex items-end gap-[2.5px] h-4" aria-hidden="true">
              <span className="w-[2.5px] rounded-full bg-[#8B5CF6] eq-bar-1" />
              <span className="w-[2.5px] rounded-full bg-[#6366F1] eq-bar-2" />
              <span className="w-[2.5px] rounded-full bg-[#A78BFA] eq-bar-3" />
              <span className="w-[2.5px] rounded-full bg-[#F59E0B] eq-bar-4" />
            </span>
          ) : soundEnabled ? (
            <Volume2 className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
          ) : (
            <VolumeX className="w-4 h-4" />
          )}
        </button>
      </div>
    </div>
  );
}
