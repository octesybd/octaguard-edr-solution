export type UiSoundKind = 'hover' | 'click' | 'open' | 'success' | 'toggle' | 'scroll';

export interface AudioPreferences {
  soundEnabled: boolean;
  ambientEnabled: boolean;
  volume: number; // 0..1
}

const PREFS_KEY = 'octaguard_audio_prefs';

const DEFAULT_PREFS: AudioPreferences = {
  soundEnabled: false,
  ambientEnabled: false,
  volume: 0.45,
};

let audioCtx: AudioContext | null = null;
let masterGain: GainNode | null = null;
let ambientGain: GainNode | null = null;
let ambientOscs: OscillatorNode[] = [];
let ambientChordTimer: number | null = null;
let ambientPulseTimer: number | null = null;
let ambientActive = false;
let lastHoverTime = 0;

function getContext(): AudioContext | null {
  try {
    if (typeof window === 'undefined') return null;
    const AudioContextCtor =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
    if (!AudioContextCtor) return null;
    if (!audioCtx) {
      audioCtx = new AudioContextCtor();
      masterGain = audioCtx.createGain();
      masterGain.gain.value = loadAudioPreferences().volume;
      masterGain.connect(audioCtx.destination);
    }
    if (audioCtx.state === 'suspended') {
      void audioCtx.resume();
    }
    return audioCtx;
  } catch {
    return null;
  }
}

export function loadAudioPreferences(): AudioPreferences {
  if (typeof window === 'undefined') return { ...DEFAULT_PREFS };
  try {
    const raw = window.localStorage.getItem(PREFS_KEY);
    if (!raw) return { ...DEFAULT_PREFS };
    const parsed = JSON.parse(raw) as Partial<AudioPreferences>;
    return {
      soundEnabled: typeof parsed.soundEnabled === 'boolean' ? parsed.soundEnabled : DEFAULT_PREFS.soundEnabled,
      ambientEnabled: typeof parsed.ambientEnabled === 'boolean' ? parsed.ambientEnabled : DEFAULT_PREFS.ambientEnabled,
      volume:
        typeof parsed.volume === 'number' && Number.isFinite(parsed.volume)
          ? Math.max(0, Math.min(1, parsed.volume))
          : DEFAULT_PREFS.volume,
    };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

export function saveAudioPreferences(prefs: AudioPreferences): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore quota errors
  }
  setMasterVolume(prefs.volume);
}

export function setMasterVolume(volume: number): void {
  const clamped = Math.max(0, Math.min(1, volume));
  if (masterGain && audioCtx) {
    const now = audioCtx.currentTime;
    masterGain.gain.cancelScheduledValues(now);
    masterGain.gain.setTargetAtTime(clamped, now, 0.04);
  }
}

export function playAlertChime(severity: 'critical' | 'high' | 'info' = 'critical'): void {
  try {
    const ctx = getContext();
    if (!ctx || !masterGain) return;

    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();

    osc.type = severity === 'critical' ? 'triangle' : 'sine';
    const baseFreq = severity === 'critical' ? 880 : severity === 'high' ? 660 : 520;
    osc.frequency.setValueAtTime(baseFreq, now);
    osc.frequency.exponentialRampToValueAtTime(severity === 'critical' ? 620 : 780, now + 0.14);

    gain.gain.setValueAtTime(0.0001, now);
    gain.gain.exponentialRampToValueAtTime(0.11, now + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);

    osc.connect(gain);
    gain.connect(masterGain);
    osc.start(now);
    osc.stop(now + 0.26);
  } catch {
    // Browser autoplay policies may silently block audio
  }
}

export function playUiSound(kind: UiSoundKind): void {
  try {
    const nowMs = Date.now();
    if (kind === 'hover') {
      if (nowMs - lastHoverTime < 65) return;
      lastHoverTime = nowMs;
    }

    const ctx = getContext();
    if (!ctx || !masterGain) return;
    if (ctx.state === 'suspended') return;

    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();

    if (kind === 'hover') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(640, now);
      osc.frequency.exponentialRampToValueAtTime(860, now + 0.032);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.022, now + 0.006);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.045);
      osc.connect(gain);
      gain.connect(masterGain);
      osc.start(now);
      osc.stop(now + 0.05);
      return;
    }

    if (kind === 'click') {
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(420, now);
      osc.frequency.exponentialRampToValueAtTime(220, now + 0.055);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.055, now + 0.008);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.07);
      osc.connect(gain);
      gain.connect(masterGain);
      osc.start(now);
      osc.stop(now + 0.075);
      return;
    }

    if (kind === 'open') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(340, now);
      osc.frequency.exponentialRampToValueAtTime(680, now + 0.11);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.05, now + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.15);
      osc.connect(gain);
      gain.connect(masterGain);
      osc.start(now);
      osc.stop(now + 0.16);
      return;
    }

    if (kind === 'scroll') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(380, now);
      osc.frequency.exponentialRampToValueAtTime(920, now + 0.18);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.042, now + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.22);
      osc.connect(gain);
      gain.connect(masterGain);
      osc.start(now);
      osc.stop(now + 0.24);
      return;
    }

    if (kind === 'toggle') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(520, now);
      osc.frequency.setValueAtTime(740, now + 0.045);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.05, now + 0.01);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.12);
      osc.connect(gain);
      gain.connect(masterGain);
      osc.start(now);
      osc.stop(now + 0.13);
      return;
    }

    // success — two-note warm crystalline chime
    osc.type = 'sine';
    osc.frequency.setValueAtTime(523.25, now);
    osc.frequency.setValueAtTime(659.25, now + 0.07);
    gain.gain.setValueAtTime(0.0001, now);
    gain.gain.exponentialRampToValueAtTime(0.06, now + 0.012);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.22);
    osc.connect(gain);
    gain.connect(masterGain);
    osc.start(now);
    osc.stop(now + 0.24);
  } catch {
    // Ignore audio errors
  }
}

// Calm, futuristic SOC ambient chord progression (Hz): Cmaj9 → Am9 → Fmaj7 → G6
const AMBIENT_CHORDS: number[][] = [
  [130.81, 196.0, 246.94, 293.66], // Cmaj9
  [110.0, 164.81, 220.0, 246.94],  // Am9
  [87.31, 130.81, 164.81, 220.0],  // Fmaj7
  [98.0, 146.83, 196.0, 246.94],   // G6
];

const TELEMETRY_BELLS = [523.25, 587.33, 659.25, 783.99, 987.77, 1046.5];

export function isAmbientPlaying(): boolean {
  return ambientActive;
}

export function startAmbientMusic(): void {
  try {
    if (ambientActive) return;
    const ctx = getContext();
    if (!ctx || !masterGain) return;

    ambientActive = true;
    const padGain = ctx.createGain();
    padGain.gain.setValueAtTime(0.0001, ctx.currentTime);
    padGain.gain.exponentialRampToValueAtTime(0.075, ctx.currentTime + 1.8);

    // Warm low-pass filter so pad feels silky, atmospheric, and non-fatiguing
    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.setValueAtTime(620, ctx.currentTime);
    filter.Q.setValueAtTime(1.1, ctx.currentTime);

    // Gentle LFO breathing on the filter cutoff
    const lfo = ctx.createOscillator();
    const lfoGain = ctx.createGain();
    lfo.type = 'sine';
    lfo.frequency.setValueAtTime(0.11, ctx.currentTime);
    lfoGain.gain.setValueAtTime(210, ctx.currentTime);
    lfo.connect(lfoGain);
    lfoGain.connect(filter.frequency);
    lfo.start();

    filter.connect(padGain);
    padGain.connect(masterGain);
    ambientGain = padGain;

    let chordIdx = 0;
    const oscs: OscillatorNode[] = [lfo];
    for (let i = 0; i < 4; i++) {
      const osc = ctx.createOscillator();
      osc.type = i === 0 ? 'sine' : 'triangle';
      osc.frequency.setValueAtTime(AMBIENT_CHORDS[0]![i]!, ctx.currentTime);
      osc.detune.setValueAtTime((i - 1.5) * 4.5, ctx.currentTime);
      const voiceGain = ctx.createGain();
      voiceGain.gain.value = i === 0 ? 0.36 : 0.19;
      osc.connect(voiceGain);
      voiceGain.connect(filter);
      osc.start();
      oscs.push(osc);
    }
    ambientOscs = oscs;

    // Smoothly glide between chords every 7.5s
    ambientChordTimer = window.setInterval(() => {
      if (!audioCtx || !ambientActive) return;
      chordIdx = (chordIdx + 1) % AMBIENT_CHORDS.length;
      const chord = AMBIENT_CHORDS[chordIdx]!;
      const now = audioCtx.currentTime;
      for (let i = 0; i < 4; i++) {
        const osc = ambientOscs[i + 1];
        if (osc) osc.frequency.setTargetAtTime(chord[i]!, now, 1.4);
      }
    }, 7500);

    // Soft crystalline ambient ping every ~4.8s
    ambientPulseTimer = window.setInterval(() => {
      if (!audioCtx || !ambientGain || !ambientActive) return;
      try {
        const note = TELEMETRY_BELLS[Math.floor(Math.random() * TELEMETRY_BELLS.length)]!;
        const now = audioCtx.currentTime;
        const ping = audioCtx.createOscillator();
        const pGain = audioCtx.createGain();
        ping.type = 'sine';
        ping.frequency.setValueAtTime(note, now);
        pGain.gain.setValueAtTime(0.0001, now);
        pGain.gain.exponentialRampToValueAtTime(0.14, now + 0.04);
        pGain.gain.exponentialRampToValueAtTime(0.0001, now + 1.6);
        ping.connect(pGain);
        pGain.connect(ambientGain);
        ping.start(now);
        ping.stop(now + 1.65);
      } catch {
        // ignore
      }
    }, 4800);
  } catch {
    ambientActive = false;
  }
}

export function stopAmbientMusic(): void {
  ambientActive = false;
  if (ambientChordTimer !== null) {
    window.clearInterval(ambientChordTimer);
    ambientChordTimer = null;
  }
  if (ambientPulseTimer !== null) {
    window.clearInterval(ambientPulseTimer);
    ambientPulseTimer = null;
  }
  const prevGain = ambientGain;
  const prevOscs = ambientOscs;
  ambientGain = null;
  ambientOscs = [];

  if (audioCtx && prevGain) {
    const now = audioCtx.currentTime;
    try {
      prevGain.gain.cancelScheduledValues(now);
      prevGain.gain.setTargetAtTime(0.0001, now, 0.16);
    } catch {
      // ignore
    }
    window.setTimeout(() => {
      for (const osc of prevOscs) {
        try {
          osc.stop();
          osc.disconnect();
        } catch {
          // ignore
        }
      }
      try {
        prevGain.disconnect();
      } catch {
        // ignore
      }
    }, 550);
  }
}
