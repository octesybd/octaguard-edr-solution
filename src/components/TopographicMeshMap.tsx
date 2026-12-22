import React, { useEffect, useRef, useState } from "react";
import {
  FileCheck2,
  Globe,
  Laptop,
  Network,
  ShieldCheck,
  Usb,
} from "lucide-react";

export interface TerrainZoneNode {
  id: string;
  label: string;
  sublabel: string;
  status: "synced" | "drift" | "critical";
  metricText: string;
  xPct: number; // 0..100
  yPct: number; // 0..100 (pin head position)
  stemDropPct: number; // vertical stem length down to terrain
  targetView: string;
  iconKey: "auth" | "endpoints" | "network" | "usb" | "web" | "audit";
}

interface Props {
  nodes: TerrainZoneNode[];
  onSelectNode: (targetView: string) => void;
}

const NODE_ICONS = {
  auth: ShieldCheck,
  endpoints: Laptop,
  network: Network,
  usb: Usb,
  web: Globe,
  audit: FileCheck2,
};

const STATUS_STYLE = {
  synced: {
    ring: "border-[#10B981]/65 bg-[#0B0E11]/90 text-[#34D399] shadow-[0_0_18px_rgba(16,185,129,0.28)]",
    stem: "#10B981",
    dot: "bg-[#10B981]",
    text: "text-[#34D399]",
    label: "Synced",
  },
  drift: {
    ring: "border-[#F59E0B]/70 bg-[#0B0E11]/90 text-[#F59E0B] shadow-[0_0_18px_rgba(245,158,11,0.28)]",
    stem: "#F59E0B",
    dot: "bg-[#F59E0B]",
    text: "text-[#F59E0B]",
    label: "Drift",
  },
  critical: {
    ring: "border-[#F97316]/80 bg-[#0B0E11]/90 text-[#F97316] shadow-[0_0_22px_rgba(249,115,22,0.36)]",
    stem: "#F97316",
    dot: "bg-[#F97316]",
    text: "text-[#F97316]",
    label: "Critical",
  },
};

/**
 * Interactive 3D wireframe topographic terrain mesh inspired by modern SOC
 * environment maps. Renders a smooth emerald contour field on Canvas 2D with
 * clickable zone nodes anchored on vertical stems.
 */
export function TopographicMeshMap({ nodes, onSelectNode }: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const hoveredNode = hoveredId
    ? (nodes.find((n) => n.id === hoveredId) ?? null)
    : null;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    let rafId = 0;
    let width = 0;
    let height = 0;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(200, Math.floor(rect.width));
      height = Math.max(160, Math.floor(rect.height));
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    // Subtle elevation function with 3 mountain ridges echoing the reference map
    const elevation = (u: number, v: number, t: number): number => {
      const ridge1 =
        Math.exp(-((u - 0.54) ** 2 / 0.032 + (v - 0.42) ** 2 / 0.08)) * 1.15;
      const ridge2 =
        Math.exp(-((u - 0.24) ** 2 / 0.045 + (v - 0.55) ** 2 / 0.09)) * 0.62;
      const ridge3 =
        Math.exp(-((u - 0.8) ** 2 / 0.04 + (v - 0.48) ** 2 / 0.1)) * 0.72;
      const ripple =
        Math.sin(u * 10 + t * 0.55) * Math.cos(v * 7 - t * 0.35) * 0.07 +
        Math.sin(u * 19 - v * 12 + t * 0.4) * 0.025;
      return Math.max(0, ridge1 + ridge2 + ridge3 + ripple);
    };

    const drawFrame = (timeMs: number) => {
      const t = prefersReduced ? 0 : timeMs * 0.001;
      ctx.clearRect(0, 0, width, height);

      const isDark = document.documentElement.classList.contains("dark");

      // Soft ambient emerald glow under the primary peak
      const glow = ctx.createRadialGradient(
        width * 0.54,
        height * 0.52,
        10,
        width * 0.54,
        height * 0.56,
        width * 0.48,
      );
      if (isDark) {
        glow.addColorStop(0, "rgba(16, 185, 129, 0.20)");
        glow.addColorStop(0.55, "rgba(16, 185, 129, 0.06)");
        glow.addColorStop(1, "rgba(11, 14, 17, 0)");
      } else {
        glow.addColorStop(0, "rgba(16, 185, 129, 0.14)");
        glow.addColorStop(1, "rgba(255, 255, 255, 0)");
      }
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, width, height);

      const cols = 42;
      const rows = 20;
      const baseTop = height * 0.3;
      const spanY = height * 0.64;
      const maxLift = height * 0.28;

      const project = (col: number, row: number): [number, number, number] => {
        const u = col / (cols - 1);
        const v = row / (rows - 1);
        const persp = 0.72 + v * 0.42;
        const x = width * 0.5 + (u - 0.5) * width * 0.96 * persp;
        const h = elevation(u, v, t);
        const y = baseTop + v * spanY - h * maxLift * (0.65 + v * 0.35);
        return [x, y, h];
      };

      // Draw horizontal contour lines
      ctx.lineWidth = 0.9;
      for (let r = 0; r < rows; r += 1) {
        const v = r / (rows - 1);
        ctx.beginPath();
        for (let c = 0; c < cols; c += 1) {
          const [x, y] = project(c, r);
          if (c === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        const alpha = (isDark ? 0.11 : 0.12) + v * (isDark ? 0.22 : 0.14);
        ctx.strokeStyle = isDark
          ? `rgba(52, 211, 153, ${alpha.toFixed(3)})`
          : `rgba(5, 150, 105, ${alpha.toFixed(3)})`;
        ctx.stroke();
      }

      // Draw subtle ridge-top cross lines + luminous dots on peaks
      for (let c = 0; c < cols; c += 2) {
        ctx.beginPath();
        for (let r = 0; r < rows; r += 1) {
          const [x, y] = project(c, r);
          if (r === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = isDark
          ? "rgba(16, 185, 129, 0.08)"
          : "rgba(16, 185, 129, 0.09)";
        ctx.stroke();
      }

      for (let r = 0; r < rows; r += 1) {
        for (let c = 0; c < cols; c += 1) {
          const [x, y, h] = project(c, r);
          if (h > 0.22) {
            const alpha = Math.min(0.75, (h - 0.18) * 0.72);
            ctx.fillStyle = isDark
              ? `rgba(52, 211, 153, ${alpha.toFixed(3)})`
              : `rgba(5, 150, 105, ${(alpha * 0.85).toFixed(3)})`;
            const radius = h > 0.75 ? 1.5 : 1.05;
            ctx.beginPath();
            ctx.arc(x, y, radius, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }

      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };

    drawFrame(0);
    if (!prefersReduced) {
      rafId = window.requestAnimationFrame(drawFrame);
    }

    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, []);

  return (
    <div className="relative w-full h-[270px] sm:h-[300px] overflow-hidden rounded-xl bg-slate-50/70 dark:bg-[#0B0E11]/70">
      {/* Subtle 3D wireframe terrain canvas */}
      <canvas
        ref={canvasRef}
        className="w-full h-full block"
        aria-hidden="true"
      />

      {/* Curved emerald signal arcs connecting the zone nodes */}
      <svg
        viewBox="0 0 100 100"
        preserveAspectRatio="none"
        className="absolute inset-0 w-full h-full pointer-events-none"
        aria-hidden="true"
      >
        <path
          d="M 16 40 Q 28 32, 34 52 T 54 34 T 74 58 T 87 38"
          fill="none"
          stroke="#10B981"
          strokeWidth="0.35"
          strokeDasharray="1.4 1.2"
          strokeOpacity="0.45"
        />
        <path
          d="M 34 52 Q 46 66, 62 62 T 87 38"
          fill="none"
          stroke="#34D399"
          strokeWidth="0.28"
          strokeOpacity="0.28"
        />
      </svg>

      {/* Interactive Environment Nodes */}
      {nodes.map((node) => {
        const Icon = NODE_ICONS[node.iconKey];
        const st = STATUS_STYLE[node.status];
        const isHover = hoveredId === node.id;

        return (
          <div
            key={node.id}
            style={{ left: `${node.xPct}%`, top: `${node.yPct}%` }}
            className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center z-10"
          >
            <button
              type="button"
              onMouseEnter={() => setHoveredId(node.id)}
              onMouseLeave={() => setHoveredId(null)}
              onFocus={() => setHoveredId(node.id)}
              onBlur={() => setHoveredId(null)}
              onClick={() => onSelectNode(node.targetView)}
              aria-label={`${node.label}: ${node.metricText} (${st.label})`}
              className={`group relative w-10 h-10 sm:w-11 sm:h-11 rounded-full border-2 flex items-center justify-center transition-transform duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#34D399] ${st.ring} ${
                isHover ? "scale-110" : "hover:scale-105"
              }`}
            >
              <Icon className="w-4 h-4 sm:w-4.5 sm:h-4.5" />
            </button>

            <span className="mt-1 px-1.5 py-0.5 rounded bg-white/85 dark:bg-[#0B0E11]/85 text-[10.5px] font-medium text-slate-900 dark:text-[#F3F4F6] whitespace-nowrap shadow-sm">
              {node.label}
            </span>

            {/* Vertical telemetry stem dropping into the terrain ridge */}
            <div
              className="w-px pointer-events-none opacity-65"
              style={{
                height: `${node.stemDropPct}px`,
                background: `linear-gradient(to bottom, ${st.stem}, transparent)`,
              }}
              aria-hidden="true"
            />
            <span
              className={`w-1.5 h-1.5 rounded-full ${st.dot} -mt-1 opacity-85 pointer-events-none`}
              aria-hidden="true"
            />
          </div>
        );
      })}

      {/* Floating readout on hover */}
      {hoveredNode && (
        <div className="absolute bottom-3 left-3 right-3 sm:right-auto z-20 rounded-lg border border-slate-200 dark:border-[#232B35] bg-white/95 dark:bg-[#14191F]/95 backdrop-blur-md px-3.5 py-2 shadow-lg flex items-center justify-between gap-4 text-xs">
          <div>
            <div className="font-semibold text-slate-900 dark:text-[#F3F4F6] flex items-center gap-1.5">
              <span>{hoveredNode.label}</span>
              <span
                className={`font-mono text-[10.5px] ${STATUS_STYLE[hoveredNode.status].text}`}
              >
                {STATUS_STYLE[hoveredNode.status].label}
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-[#9CA3AF] tabular-nums">
              {hoveredNode.metricText} · {hoveredNode.sublabel}
            </div>
          </div>
          <span className="font-mono text-[10.5px] text-[#10B981] shrink-0">
            Open →
          </span>
        </div>
      )}
    </div>
  );
}
