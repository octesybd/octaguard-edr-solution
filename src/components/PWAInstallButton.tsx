import React, { useState } from 'react';
import { Download, Share2, WifiOff, X } from 'lucide-react';
import { useOnlineStatus, usePWAInstall } from '../hooks/usePWAInstall';

export const PWAInstallButton: React.FC<{ compact?: boolean }> = ({ compact = false }) => {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  if (isInstalled) return null;

  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        className={`inline-flex items-center gap-1.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold transition-colors cursor-pointer whitespace-nowrap ${
          compact ? 'px-2.5 py-1 text-[10.5px]' : 'px-4 py-2 text-xs shadow-sm'
        }`}
      >
        <Download className={compact ? 'w-3 h-3' : 'w-3.5 h-3.5'} />
        <span>{compact ? 'Install App' : 'Install OctaGuard App'}</span>
      </button>
    );
  }

  if (isIOS) {
    return (
      <>
        <button
          type="button"
          onClick={() => setShowIOSGuide(true)}
          className={`inline-flex items-center gap-1.5 rounded-lg border border-[#10B981]/45 bg-[#10B981]/10 text-[#10B981] dark:text-[#34D399] font-semibold hover:bg-[#10B981]/20 cursor-pointer whitespace-nowrap ${
            compact ? 'px-2.5 py-1 text-[10.5px]' : 'px-3.5 py-2 text-xs'
          }`}
        >
          <Share2 className={compact ? 'w-3 h-3' : 'w-3.5 h-3.5'} />
          <span>Install on iOS</span>
        </button>

        {showIOSGuide && (
          <div className="fixed inset-0 z-[70] flex items-center justify-center bg-black/65 backdrop-blur-sm p-4">
            <div className="w-full max-w-sm rounded-2xl border border-[#232B35] bg-[#14191F] p-6 text-[#F3F4F6] shadow-2xl space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-bold">Install on iPhone / iPad</h3>
                <button
                  type="button"
                  onClick={() => setShowIOSGuide(false)}
                  className="text-[#9CA3AF] hover:text-[#F3F4F6] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <ol className="text-xs text-[#9CA3AF] space-y-2 list-decimal pl-4 leading-relaxed">
                <li>Tap the <strong className="text-[#F3F4F6]">Share</strong> button in Safari&apos;s toolbar.</li>
                <li>Scroll down and tap <strong className="text-[#F3F4F6]">Add to Home Screen</strong>.</li>
                <li>Tap <strong className="text-[#34D399]">Add</strong> to launch OctaGuard standalone.</li>
              </ol>
              <button
                type="button"
                onClick={() => setShowIOSGuide(false)}
                className="w-full rounded-lg bg-[#10B981] hover:bg-[#34D399] py-2 text-xs font-semibold text-[#0B0E11] cursor-pointer"
              >
                Got It
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
};

export const OfflineIndicator: React.FC = () => {
  const isOnline = useOnlineStatus();
  if (isOnline) return null;

  return (
    <div className="fixed bottom-20 left-4 z-50 flex items-center gap-2 rounded-lg border border-[#F59E0B]/50 bg-[#14191F]/95 px-3 py-2 text-xs font-medium text-[#F59E0B] shadow-2xl backdrop-blur-xl no-print">
      <WifiOff className="w-3.5 h-3.5 animate-pulse" />
      <span>Offline Mode — Cached console shell active.</span>
    </div>
  );
};
