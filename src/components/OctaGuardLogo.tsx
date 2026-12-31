import React, { useEffect, useState } from 'react';

interface IconProps {
  size?: number;
  className?: string;
  animated?: boolean;
  paused?: boolean;
  pauseOnHover?: boolean;
}

/**
 * OctaGuard by Octesy — Bespoke 8-Blade Kinetic Aperture Emblem.
 * Pure negative-space architectural geometry (NO enclosing box, NO cliché shield, NO checkmark).
 * Eight precision-angled dual-facet blades converge in rotational symmetry into an octagonal
 * security vault aperture, with Cyber Emerald (#10B981) -> Matrix Mint (#34D399) metallic depth
 * and one subtle Signal/Platinum keystone blade nodding to "Guard" / continuous verification.
 */
export function OctaGuardIcon({
  size = 36,
  className = '',
  animated = false,
  paused = false,
  pauseOnHover = false,
}: IconProps) {
  const uid = React.useId().replace(/:/g, '');
  const litGrad = `og-k-lit-${uid}`;
  const midGrad = `og-k-mid-${uid}`;
  const deepGrad = `og-k-deep-${uid}`;
  const keyGrad = `og-k-key-${uid}`;
  const glowId = `og-k-glow-${uid}`;

  // Build 8 interlocking shutter/armor blades arranged around (50, 50)
  // Each blade has a bright chamfered outer facet and a darker inner bevel facet for sculpted 3D depth.
  const blades = Array.from({ length: 8 }, (_, i) => i * 45);

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="OctaGuard emblem"
    >
      <defs>
        <linearGradient id={litGrad} x1="20" y1="0" x2="80" y2="55" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#C4B5FD" />
          <stop offset="45%" stopColor="#A78BFA" />
          <stop offset="100%" stopColor="#8B5CF6" />
        </linearGradient>
        <linearGradient id={midGrad} x1="0" y1="0" x2="100" y2="100" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#8B5CF6" />
          <stop offset="100%" stopColor="#4F46E5" />
        </linearGradient>
        <linearGradient id={deepGrad} x1="50" y1="0" x2="50" y2="50" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#312E81" />
          <stop offset="100%" stopColor="#09080F" />
        </linearGradient>
        <linearGradient id={keyGrad} x1="30" y1="5" x2="75" y2="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F3F2F8" />
          <stop offset="100%" stopColor="#A78BFA" />
        </linearGradient>
        <radialGradient id={glowId} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#A78BFA" stopOpacity="0.48" />
          <stop offset="55%" stopColor="#8B5CF6" stopOpacity="0.16" />
          <stop offset="100%" stopColor="#6366F1" stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* Subtle ambient core luminescence */}
      <circle cx="50" cy="50" r="36" fill={`url(#${glowId})`} />

      {/* Rotating outer kinetic aperture ring */}
      <g
        className={
          animated
            ? `animate-octa-cw ${pauseOnHover ? 'octa-pause-on-hover' : ''} ${paused ? 'octa-spin-paused' : ''}`
            : undefined
        }
        style={{ transformOrigin: '50px 50px' }}
      >
        {blades.map((angle, idx) => {
          const isKeystone = idx === 0;
          const isAlternate = idx % 2 === 1;
          return (
            <g key={angle} transform={`rotate(${angle} 50 50)`}>
              {/* Outer razor-sharp wing facet */}
              <path
                d="M50 7L71 19L61 36.5L47.5 23L50 7Z"
                fill={isKeystone ? `url(#${keyGrad})` : isAlternate ? `url(#${midGrad})` : `url(#${litGrad})`}
              />
              {/* Inner recessed bevel shadow creating turbine/vault depth */}
              <path
                d="M47.5 23L61 36.5L52.5 34.2L41 28.5L47.5 23Z"
                fill={`url(#${deepGrad})`}
                fillOpacity={isKeystone ? 0.5 : 0.72}
              />
            </g>
          );
        })}
      </g>

      {/* Precision razor hairline ring framing the central aperture */}
      <circle
        cx="50"
        cy="50"
        r="19.5"
        stroke="#A78BFA"
        strokeWidth="1.2"
        strokeOpacity="0.48"
      />

      {/* Inner clean suspended octagonal prism core (negative space heart) */}
      <path
        d="M50 36.5L59.5 40.5L63.5 50L59.5 59.5L50 63.5L40.5 59.5L36.5 50L40.5 40.5L50 36.5Z"
        fill="#09080F"
        stroke="#8B5CF6"
        strokeWidth="1.6"
      />

      {/* Signature inner glowing core jewel */}
      <path
        d="M50 42.5L55.5 48L50 57.5L44.5 48L50 42.5Z"
        fill={`url(#${keyGrad})`}
      />
    </svg>
  );
}

interface LogoProps {
  compact?: boolean;
  subtitle?: string;
  className?: string;
  size?: number;
}

/**
 * Full horizontal OctaGuard wordmark lockup crafted for the Octesy brand.
 */
export function OctaGuardLogo({
  compact = false,
  subtitle = 'OCTESY SECURITY',
  className = '',
  size = 38,
}: LogoProps) {
  if (compact) {
    return (
      <div className={`inline-flex items-center justify-center shrink-0 ${className}`}>
        <OctaGuardIcon size={size} />
      </div>
    );
  }

  return (
    <div className={`inline-flex items-center gap-3 select-none shrink-0 ${className}`}>
      <OctaGuardIcon size={size} />
      <div className="flex flex-col leading-none">
        <div className="flex items-baseline gap-0.5 font-display text-[19px] font-extrabold tracking-[-0.035em] whitespace-nowrap">
          <span className="text-slate-900 dark:text-[#F3F2F8]">Octa</span>
          <span className="bg-gradient-to-r from-[#8B5CF6] via-[#A78BFA] to-[#6366F1] bg-clip-text text-transparent">
            Guard
          </span>
          <span className="ml-1 w-1.5 h-1.5 rounded-full bg-[#A78BFA] mb-[3px] inline-block" aria-hidden="true" />
        </div>
        <span className="mt-1 font-mono text-[9px] font-semibold tracking-[0.26em] text-slate-500 dark:text-[#948FA8] whitespace-nowrap uppercase">
          {subtitle}
        </span>
      </div>
    </div>
  );
}

interface LoaderProps {
  label?: string;
  sublabel?: string;
  size?: number;
  fullScreen?: boolean;
  cycleMessages?: boolean;
  className?: string;
}

const BOOT_STEPS = [
  'Initializing Octesy Zero-Trust Core...',
  'Verifying SHA-256 immutable audit chain...',
  'Synchronizing encrypted endpoint mesh...',
  'Arming kinetic threat-hunting engine...',
];

/**
 * Full-screen & inline kinetic aperture loader showcasing the rotating 8-blade OctaGuard emblem.
 */
export function OctaLoader({
  label = 'OctaGuard Command Console',
  sublabel,
  size = 148,
  fullScreen = false,
  cycleMessages = false,
  className = '',
}: LoaderProps) {
  const uid = React.useId().replace(/:/g, '');
  const arcGrad = `og-arc-${uid}`;
  const [stepIdx, setStepIdx] = useState(0);

  useEffect(() => {
    if (!cycleMessages) return;
    const timer = window.setInterval(() => {
      setStepIdx((prev) => (prev + 1) % BOOT_STEPS.length);
    }, 520);
    return () => window.clearInterval(timer);
  }, [cycleMessages]);

  const activeSublabel =
    sublabel ?? (cycleMessages ? BOOT_STEPS[stepIdx] : 'Synchronizing telemetry & policy engine...');

  const content = (
    <div
      className={`relative z-10 flex flex-col items-center justify-center gap-6 px-6 ${className}`}
      role="status"
      aria-live="polite"
    >
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        {/* Expanding sonar pulse */}
        <div className="absolute inset-4 rounded-full border border-[#8B5CF6]/40 animate-octa-pulse-ring pointer-events-none" />

        {/* Soft ambient radial halo */}
        <div
          className="absolute inset-0 rounded-full blur-3xl opacity-35 pointer-events-none"
          style={{ background: 'radial-gradient(circle, #8B5CF6 0%, transparent 68%)' }}
        />

        {/* Ultra-fine outer telemetry orbital arcs */}
        <svg width={size} height={size} viewBox="0 0 160 160" fill="none" className="absolute inset-0">
          <defs>
            <linearGradient id={arcGrad} x1="0" y1="0" x2="160" y2="160" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#C4B5FD" />
              <stop offset="55%" stopColor="#8B5CF6" />
              <stop offset="100%" stopColor="#6366F1" stopOpacity="0.06" />
            </linearGradient>
          </defs>

          <circle cx="80" cy="80" r="74" stroke="#262238" strokeWidth="1" strokeDasharray="1.5 8" />
          <g className="animate-octa-ccw">
            <circle
              cx="80"
              cy="80"
              r="65"
              stroke={`url(#${arcGrad})`}
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeDasharray="120 290"
            />
          </g>
          <g className="animate-octa-cw-fast">
            <circle cx="80" cy="6" r="2.8" fill="#A78BFA" />
            <circle cx="80" cy="6" r="6" fill="#8B5CF6" fillOpacity="0.28" />
          </g>
        </svg>

        {/* Live spinning 8-blade kinetic OctaGuard emblem */}
        <div className="animate-octa-breathe relative z-10">
          <OctaGuardIcon size={Math.round(size * 0.56)} animated />
        </div>
      </div>

      <div className="flex flex-col items-center gap-2 text-center max-w-xs">
        <div className="font-display text-base font-extrabold tracking-[-0.025em] text-slate-900 dark:text-[#F3F2F8]">
          {label}
        </div>
        <div className="font-mono text-[11px] text-slate-500 dark:text-[#948FA8] h-4 transition-opacity">
          {activeSublabel}
        </div>
        <div className="mt-1.5 h-[3px] w-52 rounded-full bg-slate-200 dark:bg-[#262238] overflow-hidden">
          <div className="h-full w-20 rounded-full bg-gradient-to-r from-[#6366F1] via-[#A78BFA] to-[#8B5CF6] animate-octa-bar" />
        </div>
        <div className="mt-2 font-mono text-[10px] tracking-[0.26em] text-[#A78BFA]/90 uppercase">
          Powered by Octesy
        </div>
      </div>
    </div>
  );

  if (fullScreen) {
    return (
      <div className="fixed inset-0 z-[100] flex items-center justify-center bg-[#F5F4FA] dark:bg-[#09080F] overflow-hidden">
        <div
          className="absolute -top-28 -left-24 w-[500px] h-[500px] rounded-full blur-3xl animate-octa-aurora pointer-events-none"
          style={{ background: 'radial-gradient(circle, #8B5CF6 0%, transparent 70%)' }}
        />
        <div
          className="absolute -bottom-32 -right-24 w-[520px] h-[520px] rounded-full blur-3xl opacity-18 pointer-events-none"
          style={{ background: 'radial-gradient(circle, #6366F1 0%, transparent 70%)' }}
        />
        {content}
      </div>
    );
  }

  return content;
}
