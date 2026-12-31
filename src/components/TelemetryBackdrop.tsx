import React, { useEffect, useRef } from 'react';

interface TelemetryBackdropProps {
  theme: 'dark' | 'light';
  enabled: boolean;
  criticalCount?: number;
}

interface BgNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  isHub: boolean;
  phase: number;
}

interface BgPacket {
  from: number;
  to: number;
  t: number;
  speed: number;
  color: string;
}

interface BgPulse {
  x: number;
  y: number;
  r: number;
  maxR: number;
  color: string;
  alpha: number;
}

/**
 * Purpose-built ambient EDR/XDR backdrop for the authenticated workspace.
 * Replaces flat obsidian with deep layered atmospheric depth, a subtle masked
 * tactical micro-lattice, slow drifting aurora blooms, and a toggleable
 * 30fps Zero-Trust radar/telemetry canvas that reacts subtly to active incidents.
 */
export function TelemetryBackdrop({
  theme,
  enabled,
  criticalCount = 0,
}: TelemetryBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const criticalRef = useRef(criticalCount);
  criticalRef.current = criticalCount;

  useEffect(() => {
    if (!enabled) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let width = 0;
    let height = 0;
    let rafId = 0;
    let lastDraw = 0;
    let sweepAngle = 0;
    let tick = 0;
    let nodes: BgNode[] = [];
    let packets: BgPacket[] = [];
    let pulses: BgPulse[] = [];
    let disposed = false;

    const initScene = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Keep node count lean so background stays smooth behind complex charts
      const count = Math.min(38, Math.max(18, Math.floor((width * height) / 42000)));
      nodes = Array.from({ length: count }, (_, idx) => {
        const isHub = idx < 5;
        return {
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * (isHub ? 0.14 : 0.26),
          vy: (Math.random() - 0.5) * (isHub ? 0.14 : 0.26),
          r: isHub ? 2.5 : 1.15 + Math.random() * 0.9,
          isHub,
          phase: Math.random() * Math.PI * 2,
        };
      });
      packets = [];
      pulses = [];
    };

    const drawOctagon = (
      cx: number,
      cy: number,
      radius: number,
      rotation: number,
      stroke: string,
      dash?: number[],
    ) => {
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(rotation);
      if (dash) ctx.setLineDash(dash);
      ctx.beginPath();
      for (let i = 0; i < 8; i += 1) {
        const a = (Math.PI / 4) * i + Math.PI / 8;
        const px = Math.cos(a) * radius;
        const py = Math.sin(a) * radius;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.restore();
    };

    const drawFrame = (now: number) => {
      if (disposed) return;
      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(drawFrame);
      }

      // Pause work while tab is hidden and cap loop to ~30fps for zero UI lag
      if (document.hidden || (!prefersReduced && now - lastDraw < 32)) {
        return;
      }
      lastDraw = now;
      tick += 1;

      const isDark = theme === 'dark';
      const hasCritical = criticalRef.current > 0;
      ctx.clearRect(0, 0, width, height);

      // Subtle concentric Zero-Trust defense perimeter anchored at viewport center
      const cx = width * 0.5;
      const cy = height * 0.44;
      const baseR = Math.min(width, height) * 0.58;
      if (!prefersReduced) sweepAngle += 0.0028;

      drawOctagon(
        cx,
        cy,
        baseR * 0.42,
        sweepAngle * 0.85,
        isDark ? 'rgba(139, 92, 246, 0.11)' : 'rgba(139, 92, 246, 0.10)',
      );
      drawOctagon(
        cx,
        cy,
        baseR * 0.68,
        -sweepAngle * 0.5,
        isDark ? 'rgba(99, 102, 241, 0.09)' : 'rgba(99, 102, 241, 0.08)',
        [6, 10],
      );
      drawOctagon(
        cx,
        cy,
        baseR * 0.96,
        sweepAngle * 0.28,
        isDark ? 'rgba(167, 139, 250, 0.065)' : 'rgba(109, 40, 217, 0.06)',
      );

      // Whisper-quiet rotating sonar sweep beam
      if (!prefersReduced) {
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(sweepAngle * 2.4);
        const beam = ctx.createRadialGradient(0, 0, 12, 0, 0, baseR * 0.96);
        beam.addColorStop(
          0,
          hasCritical
            ? isDark
              ? 'rgba(239, 68, 68, 0.10)'
              : 'rgba(239, 68, 68, 0.07)'
            : isDark
              ? 'rgba(139, 92, 246, 0.12)'
              : 'rgba(139, 92, 246, 0.07)',
        );
        beam.addColorStop(1, hasCritical ? 'rgba(239, 68, 68, 0)' : 'rgba(139, 92, 246, 0)');
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.arc(0, 0, baseR * 0.96, -0.32, 0);
        ctx.closePath();
        ctx.fillStyle = beam;
        ctx.fill();
        ctx.restore();
      }

      // Advance slowly drifting endpoint nodes
      for (const n of nodes) {
        if (!prefersReduced) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < -12) n.x = width + 12;
          if (n.x > width + 12) n.x = -12;
          if (n.y < -12) n.y = height + 12;
          if (n.y > height + 12) n.y = -12;
          n.phase += 0.04;
        }
      }

      // Subtle encrypted fiber links (favor edges near viewport margins for depth)
      const maxDist = Math.min(220, Math.max(135, width * 0.145));
      const links: Array<[number, number]> = [];
      ctx.lineWidth = 0.75;
      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i]!;
        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j]!;
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist < maxDist) {
            const fade = (1 - dist / maxDist) * (isDark ? 0.17 : 0.12);
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle =
              a.isHub || b.isHub
                ? `rgba(167, 139, 250, ${fade * 1.15})`
                : `rgba(99, 102, 241, ${fade})`;
            ctx.stroke();
            links.push([i, j]);
          }
        }
      }

      // Spawn small glowing telemetry packets gliding along links
      if (!prefersReduced && links.length > 0 && tick % 14 === 0 && packets.length < 12) {
        const [i, j] = links[Math.floor(Math.random() * links.length)]!;
        const palette = hasCritical
          ? ['#A78BFA', '#6366F1', '#EF4444', '#F59E0B']
          : ['#A78BFA', '#8B5CF6', '#6366F1', '#10B981'];
        packets.push({
          from: Math.random() > 0.5 ? i : j,
          to: Math.random() > 0.5 ? j : i,
          t: 0,
          speed: 0.011 + Math.random() * 0.012,
          color: palette[Math.floor(Math.random() * palette.length)]!,
        });
      }

      packets = packets.filter((p) => {
        if (p.from === p.to) return false;
        const a = nodes[p.from];
        const b = nodes[p.to];
        if (!a || !b) return false;
        p.t += p.speed;
        if (p.t >= 1) return false;
        const px = a.x + (b.x - a.x) * p.t;
        const py = a.y + (b.y - a.y) * p.t;
        ctx.beginPath();
        ctx.arc(px, py, 1.8, 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        ctx.globalAlpha = isDark ? 0.72 : 0.45;
        ctx.fill();
        ctx.globalAlpha = 1;
        return true;
      });

      // Occasional expanding threat/heartbeat sonar ring from hub nodes
      if (!prefersReduced && tick % (hasCritical ? 68 : 110) === 0 && nodes.length > 0) {
        const hub = nodes[Math.floor(Math.random() * Math.min(5, nodes.length))]!;
        pulses.push({
          x: hub.x,
          y: hub.y,
          r: 4,
          maxR: 95 + Math.random() * 75,
          color: hasCritical && Math.random() > 0.45 ? '#EF4444' : '#8B5CF6',
          alpha: isDark ? 0.28 : 0.16,
        });
      }

      pulses = pulses.filter((p) => {
        p.r += 1.05;
        const life = 1 - p.r / p.maxR;
        if (life <= 0) return false;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.strokeStyle = p.color;
        ctx.globalAlpha = p.alpha * life;
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.globalAlpha = 1;
        return true;
      });

      // Draw crisp endpoint dots
      for (const n of nodes) {
        const pulse = n.isHub ? Math.sin(n.phase) * 0.8 : 0;
        if (n.isHub) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + 4 + pulse, 0, Math.PI * 2);
          ctx.strokeStyle = isDark ? 'rgba(167, 139, 250, 0.24)' : 'rgba(139, 92, 246, 0.16)';
          ctx.lineWidth = 0.85;
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = n.isHub
          ? isDark
            ? 'rgba(167, 139, 250, 0.72)'
            : 'rgba(139, 92, 246, 0.48)'
          : isDark
            ? 'rgba(139, 92, 246, 0.48)'
            : 'rgba(99, 102, 241, 0.30)';
        ctx.fill();
      }
    };

    initScene();
    drawFrame(performance.now());
    window.addEventListener('resize', initScene);

    return () => {
      disposed = true;
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', initScene);
    };
  }, [enabled, theme]);

  return (
    <div
      className="fixed inset-0 z-0 pointer-events-none select-none overflow-hidden no-print"
      aria-hidden="true"
    >
      {/* 1. Deep Purple-Tinted Obsidian atmospheric base lighting */}
      <div className="absolute inset-0 bg-[#F5F4FA] dark:bg-[#09080F] transition-colors duration-300" />
      <div
        className="absolute inset-0 opacity-100"
        style={{
          backgroundImage:
            theme === 'dark'
              ? 'radial-gradient(ellipse 65% 55% at 14% 8%, rgba(139, 92, 246, 0.16), transparent 68%), radial-gradient(ellipse 55% 50% at 88% 14%, rgba(99, 102, 241, 0.13), transparent 66%), radial-gradient(ellipse 50% 45% at 78% 92%, rgba(139, 92, 246, 0.08), transparent 68%), radial-gradient(ellipse 60% 45% at 18% 88%, rgba(99, 102, 241, 0.09), transparent 66%)'
              : 'radial-gradient(ellipse 65% 55% at 14% 8%, rgba(139, 92, 246, 0.10), transparent 68%), radial-gradient(ellipse 55% 50% at 88% 14%, rgba(99, 102, 241, 0.08), transparent 66%), radial-gradient(ellipse 50% 45% at 78% 92%, rgba(167, 139, 250, 0.07), transparent 68%)',
        }}
      />

      {/* 2. Subtle masked tactical micro-dot matrix for authentic SOC depth */}
      <div className="absolute inset-0 og-tactical-dots" />

      {/* 3. Slow compositor-only drifting ambient aurora fields */}
      {enabled && (
        <>
          <div className="absolute -top-28 -left-24 w-[46vw] h-[46vw] max-w-[680px] max-h-[680px] rounded-full bg-[#8B5CF6]/14 dark:bg-[#8B5CF6]/12 blur-[110px] og-aurora-drift-a" />
          <div className="absolute -bottom-32 -right-24 w-[44vw] h-[44vw] max-w-[640px] max-h-[640px] rounded-full bg-[#6366F1]/12 dark:bg-[#6366F1]/11 blur-[120px] og-aurora-drift-b" />
        </>
      )}

      {/* 4. Toggleable 30fps live EDR telemetry & radar sweep canvas */}
      {enabled && <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" />}

      {/* 5. Soft edge vignette to keep focal weight centered on dashboard cards */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_48%,rgba(9,8,15,0.58)_100%)] opacity-0 dark:opacity-100" />
    </div>
  );
}
