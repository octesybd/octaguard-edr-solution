import React, { useEffect, useRef } from 'react';

interface CyberCanvasBgProps {
  theme: 'dark' | 'light';
  className?: string;
}

interface NodePt {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  isHub: boolean;
  pulsePhase: number;
}

interface Packet {
  from: number;
  to: number;
  progress: number;
  speed: number;
  color: string;
}

interface SonarRing {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  opacity: number;
  color: string;
}

/**
 * Unique Cybersecurity Telemetry Canvas Animation (Zero square grid boxes).
 * Renders a living Zero-Trust encrypted node constellation with glowing data packets,
 * orbital defense radar sweeps, and subtle sonar pulses reacting to pointer movement.
 */
export function CyberCanvasBg({ theme, className = '' }: CyberCanvasBgProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const pointerRef = useRef<{ x: number; y: number; active: boolean }>({ x: 0, y: 0, active: false });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let width = 0;
    let height = 0;
    let rafId = 0;
    let nodes: NodePt[] = [];
    let packets: Packet[] = [];
    let rings: SonarRing[] = [];
    let sweepAngle = 0;
    let frame = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = canvas.clientWidth;
      height = canvas.clientHeight;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const count = Math.min(58, Math.max(26, Math.floor((width * height) / 24000)));
      nodes = Array.from({ length: count }, (_, idx) => {
        const isHub = idx < 6;
        return {
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * (isHub ? 0.16 : 0.34),
          vy: (Math.random() - 0.5) * (isHub ? 0.16 : 0.34),
          r: isHub ? 3.4 : 1.7 + Math.random() * 1.4,
          isHub,
          pulsePhase: Math.random() * Math.PI * 2,
        };
      });
      packets = [];
      rings = [];
    };

    const drawHex = (cx: number, cy: number, radius: number, rotation: number, strokeStyle: string) => {
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(rotation);
      ctx.beginPath();
      for (let i = 0; i < 8; i += 1) {
        const angle = (Math.PI / 4) * i + Math.PI / 8;
        const px = Math.cos(angle) * radius;
        const py = Math.sin(angle) * radius;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.strokeStyle = strokeStyle;
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.restore();
    };

    const render = () => {
      frame += 1;
      const isDark = theme === 'dark';
      ctx.clearRect(0, 0, width, height);

      // Soft ambient layered depth glows (Deep Purple-Obsidian Cyber-SOC)
      const hubX = width * 0.32;
      const hubY = height * 0.5;
      const grad1 = ctx.createRadialGradient(hubX, hubY, 20, hubX, hubY, Math.max(width, height) * 0.60);
      grad1.addColorStop(0, isDark ? 'rgba(139, 92, 246, 0.18)' : 'rgba(139, 92, 246, 0.11)');
      grad1.addColorStop(0.5, isDark ? 'rgba(99, 102, 241, 0.06)' : 'rgba(99, 102, 241, 0.04)');
      grad1.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = grad1;
      ctx.fillRect(0, 0, width, height);

      const grad2 = ctx.createRadialGradient(width * 0.82, height * 0.22, 10, width * 0.82, height * 0.22, width * 0.44);
      grad2.addColorStop(0, isDark ? 'rgba(99, 102, 241, 0.11)' : 'rgba(99, 102, 241, 0.06)');
      grad2.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = grad2;
      ctx.fillRect(0, 0, width, height);

      // Rotating concentric octagonal Zero-Trust radar backdrop
      const baseR = Math.min(width, height) * 0.42;
      sweepAngle += prefersReduced ? 0 : 0.0022;
      drawHex(hubX, hubY, baseR * 0.52, sweepAngle * 0.9, isDark ? 'rgba(167, 139, 250, 0.16)' : 'rgba(139, 92, 246, 0.15)');
      drawHex(hubX, hubY, baseR * 0.78, -sweepAngle * 0.55, isDark ? 'rgba(99, 102, 241, 0.12)' : 'rgba(99, 102, 241, 0.11)');
      drawHex(hubX, hubY, baseR * 1.06, sweepAngle * 0.35, isDark ? 'rgba(38, 34, 56, 0.65)' : 'rgba(100, 116, 139, 0.14)');

      // Delicate rotating sonar beam wedge
      if (!prefersReduced) {
        ctx.save();
        ctx.translate(hubX, hubY);
        ctx.rotate(sweepAngle * 2.2);
        const beamGrad = ctx.createRadialGradient(0, 0, 8, 0, 0, baseR * 1.06);
        beamGrad.addColorStop(0, isDark ? 'rgba(167, 139, 250, 0.17)' : 'rgba(139, 92, 246, 0.09)');
        beamGrad.addColorStop(1, 'rgba(139, 92, 246, 0)');
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.arc(0, 0, baseR * 1.06, -0.35, 0.0);
        ctx.closePath();
        ctx.fillStyle = beamGrad;
        ctx.fill();
        ctx.restore();
      }

      // Move nodes + subtle pointer interaction
      const ptr = pointerRef.current;
      for (const n of nodes) {
        if (!prefersReduced) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < -10) n.x = width + 10;
          if (n.x > width + 10) n.x = -10;
          if (n.y < -10) n.y = height + 10;
          if (n.y > height + 10) n.y = -10;
          if (ptr.active) {
            const dx = ptr.x - n.x;
            const dy = ptr.y - n.y;
            const dist = Math.hypot(dx, dy);
            if (dist < 170 && dist > 1) {
              n.x += (dx / dist) * 0.25;
              n.y += (dy / dist) * 0.25;
            }
          }
        }
        n.pulsePhase += 0.035;
      }

      // Edge constellation links
      const maxDist = Math.min(185, Math.max(120, width * 0.14));
      const edges: Array<[number, number, number]> = [];
      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i]!;
        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j]!;
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * (isDark ? 0.26 : 0.18);
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = a.isHub || b.isHub
              ? `rgba(167, 139, 250, ${alpha * 1.2})`
              : `rgba(139, 92, 246, ${alpha})`;
            ctx.lineWidth = a.isHub && b.isHub ? 1.2 : 0.75;
            ctx.stroke();
            edges.push([i, j, dist]);
          }
        }
      }

      // Highlight edges near pointer
      if (ptr.active) {
        for (const n of nodes) {
          const dist = Math.hypot(n.x - ptr.x, n.y - ptr.y);
          if (dist < 165) {
            const alpha = (1 - dist / 165) * 0.4;
            ctx.beginPath();
            ctx.moveTo(n.x, n.y);
            ctx.lineTo(ptr.x, ptr.y);
            ctx.strokeStyle = `rgba(167, 139, 250, ${alpha})`;
            ctx.lineWidth = 0.85;
            ctx.stroke();
          }
        }
      }

      // Spawn glowing encrypted data packets traveling along constellation links
      if (!prefersReduced && edges.length > 0 && frame % 12 === 0 && packets.length < 18) {
        const picked = edges[Math.floor(Math.random() * edges.length)]!;
        const palette = ['#A78BFA', '#8B5CF6', '#6366F1', '#10B981', '#F59E0B', '#EF4444'];
        packets.push({
          from: Math.random() > 0.5 ? picked[0] : picked[1],
          to: Math.random() > 0.5 ? picked[1] : picked[0],
          progress: 0,
          speed: 0.012 + Math.random() * 0.016,
          color: palette[Math.floor(Math.random() * palette.length)]!,
        });
      }

      // Update & draw packets
      packets = packets.filter((p) => {
        if (p.from === p.to) return false;
        const a = nodes[p.from];
        const b = nodes[p.to];
        if (!a || !b) return false;
        p.progress += p.speed;
        if (p.progress >= 1) return false;
        const px = a.x + (b.x - a.x) * p.progress;
        const py = a.y + (b.y - a.y) * p.progress;
        ctx.beginPath();
        ctx.arc(px, py, 2.1, 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        ctx.shadowColor = p.color;
        ctx.shadowBlur = 10;
        ctx.fill();
        ctx.shadowBlur = 0;
        return true;
      });

      // Spawn expanding telemetry sonar rings on hub nodes
      if (!prefersReduced && frame % 95 === 0 && nodes.length > 0) {
        const hub = nodes[Math.floor(Math.random() * Math.min(6, nodes.length))]!;
        rings.push({
          x: hub.x,
          y: hub.y,
          radius: 4,
          maxRadius: 90 + Math.random() * 65,
          opacity: isDark ? 0.48 : 0.32,
          color: Math.random() > 0.82 ? '#EF4444' : Math.random() > 0.5 ? '#6366F1' : '#8B5CF6',
        });
      }

      rings = rings.filter((r) => {
        r.radius += 0.9;
        const life = 1 - r.radius / r.maxRadius;
        if (life <= 0) return false;
        ctx.beginPath();
        ctx.arc(r.x, r.y, r.radius, 0, Math.PI * 2);
        ctx.strokeStyle = r.color;
        ctx.globalAlpha = r.opacity * life;
        ctx.lineWidth = 1.1;
        ctx.stroke();
        ctx.globalAlpha = 1;
        return true;
      });

      // Draw crisp glowing nodes
      for (const n of nodes) {
        const pulse = n.isHub ? Math.sin(n.pulsePhase) * 0.9 : 0;
        if (n.isHub) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + 4.5 + pulse, 0, Math.PI * 2);
          ctx.strokeStyle = isDark ? 'rgba(167, 139, 250, 0.34)' : 'rgba(139, 92, 246, 0.25)';
          ctx.lineWidth = 1;
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = n.isHub
          ? '#A78BFA'
          : isDark
            ? 'rgba(139, 92, 246, 0.72)'
            : 'rgba(139, 92, 246, 0.52)';
        ctx.fill();
      }

      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(render);
      }
    };

    const handleMove = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointerRef.current = { x: e.clientX - rect.left, y: e.clientY - rect.top, active: true };
    };
    const handleLeave = () => {
      pointerRef.current.active = false;
    };

    resize();
    render();
    window.addEventListener('resize', resize);
    window.addEventListener('mousemove', handleMove);
    window.addEventListener('mouseleave', handleLeave);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('mousemove', handleMove);
      window.removeEventListener('mouseleave', handleLeave);
    };
  }, [theme]);

  return (
    <canvas
      ref={canvasRef}
      className={`pointer-events-none select-none ${className}`}
      aria-hidden="true"
    />
  );
}
