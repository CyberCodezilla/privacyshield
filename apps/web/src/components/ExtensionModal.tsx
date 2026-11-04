import React, { useState, useEffect } from 'react';
import { Shield, Check, Copy, Download, RefreshCw, X, ExternalLink } from 'lucide-react';

interface ExtensionModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const ExtensionModal: React.FC<ExtensionModalProps> = ({ isOpen, onClose }) => {
  const [copied, setCopied] = useState<boolean>(false);
  const [isExtensionActive, setIsExtensionActive] = useState<boolean>(false);

  useEffect(() => {
    if (!isOpen) return;

    const checkActive = () => {
      if (document.documentElement.getAttribute('data-privacy-shield-installed') === 'true') {
        setIsExtensionActive(true);
        return;
      }
      window.postMessage({ type: 'PRIVACY_SHIELD_PING_REQUEST' }, '*');
    };

    const handleMessage = (event: MessageEvent) => {
      if (event.data && event.data.type === 'PRIVACY_SHIELD_EXTENSION_ACTIVE') {
        setIsExtensionActive(true);
      }
    };

    window.addEventListener('message', handleMessage);
    checkActive();
    const interval = setInterval(checkActive, 1000);

    return () => {
      window.removeEventListener('message', handleMessage);
      clearInterval(interval);
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText('chrome://extensions');
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      window.prompt('Copy the Chrome extensions URL:', 'chrome://extensions');
    }
  };

  return (
    <div
      style={{
        position: 'fixed',
        top: 0,
        left: 0,
        width: '100vw',
        height: '100vh',
        backgroundColor: 'rgba(4, 7, 13, 0.85)',
        backdropFilter: 'blur(10px)',
        zIndex: 99999,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '20px'
      }}
      onClick={onClose}
    >
      <div
        className="glass-panel"
        style={{
          width: '100%',
          maxWidth: '720px',
          background: '#090e1a',
          border: '1px solid rgba(16, 185, 129, 0.3)',
          borderRadius: '14px',
          boxShadow: '0 25px 70px rgba(0, 0, 0, 0.85), 0 0 30px rgba(16, 185, 129, 0.15)',
          overflow: 'hidden'
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div
          style={{
            padding: '20px 24px',
            borderBottom: '1px solid var(--border-color)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            background: 'rgba(16, 185, 129, 0.05)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '38px',
                height: '38px',
                borderRadius: '8px',
                background: 'linear-gradient(135deg, #10b981 0%, #06b6d4 100%)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <Shield style={{ width: '22px', height: '22px', color: '#ffffff' }} />
            </div>
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                ACTIVATE PRIVACY SHIELD EXTENSION
              </h3>
              <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', margin: 0 }}>
                Enables zero-trust prompt protection on ChatGPT, Claude, Gemini, and DeepSeek
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            {isExtensionActive ? (
              <span className="badge" style={{ background: 'rgba(16, 185, 129, 0.2)', color: '#6ee7b7', border: '1px solid #10b981' }}>
                🟢 EXTENSION ACTIVE & SYNCED
              </span>
            ) : (
              <span className="badge" style={{ background: 'rgba(245, 158, 11, 0.2)', color: '#fcd34d', border: '1px solid #f59e0b' }}>
                ⏳ WAITING FOR EXTENSION...
              </span>
            )}
            <button
              onClick={onClose}
              style={{
                background: 'transparent',
                border: 'none',
                color: 'var(--text-muted)',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                padding: '4px'
              }}
            >
              <X style={{ width: '20px', height: '20px' }} />
            </button>
          </div>
        </div>

        {/* Body */}
        <div style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {isExtensionActive && (
            <div
              style={{
                padding: '16px',
                borderRadius: '8px',
                background: 'rgba(16, 185, 129, 0.15)',
                border: '1px solid rgba(16, 185, 129, 0.4)',
                display: 'flex',
                alignItems: 'center',
                gap: '14px'
              }}
            >
              <span style={{ fontSize: '28px' }}>🎉</span>
              <div>
                <h4 style={{ color: '#6ee7b7', fontSize: '0.95rem', fontWeight: 700, margin: '0 0 4px 0' }}>
                  PrivacyShield Extension Detected & Activated!
                </h4>
                <p style={{ fontSize: '0.8rem', color: '#a7f3d0', margin: 0 }}>
                  Your browser session is now securely connected to the local privacy engine. Prompts and credentials will be intercepted and anonymized client-side before reaching any LLM.
                </p>
              </div>
            </div>
          )}

          <div
            style={{
              padding: '12px 16px',
              borderRadius: '8px',
              background: 'rgba(99, 102, 241, 0.1)',
              border: '1px solid rgba(99, 102, 241, 0.25)',
              display: 'flex',
              alignItems: 'center',
              gap: '12px',
              fontSize: '0.85rem',
              color: '#c7d2fe'
            }}
          >
            <Download style={{ width: '18px', height: '18px', color: '#818cf8', flexShrink: 0 }} />
            <span>
              Follow these 3 simple steps to load the extension into Google Chrome:
            </span>
          </div>

          {/* Steps */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {/* Step 1 */}
            <div
              style={{
                background: 'rgba(255, 255, 255, 0.03)',
                border: '1px solid var(--border-color)',
                borderRadius: '8px',
                padding: '14px 18px',
                display: 'flex',
                gap: '14px',
                alignItems: 'flex-start'
              }}
            >
              <span className="badge" style={{ background: 'rgba(16, 185, 129, 0.2)', color: '#6ee7b7', border: '1px solid rgba(16, 185, 129, 0.3)' }}>
                STEP 1
              </span>
              <div style={{ flex: 1 }}>
                <h4 style={{ fontSize: '0.85rem', fontWeight: 700, color: '#ffffff', margin: '0 0 4px 0' }}>
                  Extract the Zip Archive
                </h4>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', margin: '0 0 8px 0' }}>
                  Locate <code>privacy-shield-extension.zip</code> in your Downloads folder and right-click to extract it.
                </p>
                <div style={{ fontSize: '0.75rem', color: '#a5b4fc', background: 'rgba(99, 102, 241, 0.1)', padding: '6px 10px', borderRadius: '4px' }}>
                  💡 <strong>Windows 1-Click Shortcut:</strong> Inside the extracted folder, double-click <code>install-helper.bat</code> to open Chrome and the folder automatically!
                </div>
              </div>
            </div>

            {/* Step 2 */}
            <div
              style={{
                background: 'rgba(255, 255, 255, 0.03)',
                border: '1px solid var(--border-color)',
                borderRadius: '8px',
                padding: '14px 18px',
                display: 'flex',
                gap: '14px',
                alignItems: 'flex-start'
              }}
            >
              <span className="badge" style={{ background: 'rgba(16, 185, 129, 0.2)', color: '#6ee7b7', border: '1px solid rgba(16, 185, 129, 0.3)' }}>
                STEP 2
              </span>
              <div style={{ flex: 1 }}>
                <h4 style={{ fontSize: '0.85rem', fontWeight: 700, color: '#ffffff', margin: '0 0 4px 0' }}>
                  Open Chrome Extensions Page
                </h4>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', margin: '0 0 8px 0' }}>
                  Open a new tab and paste this address into Chrome's URL bar:
                </p>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '10px',
                    background: 'rgba(0, 0, 0, 0.5)',
                    border: '1px solid rgba(16, 185, 129, 0.3)',
                    borderRadius: '6px',
                    padding: '8px 12px'
                  }}
                >
                  <code style={{ flex: 1, fontFamily: 'var(--font-mono)', fontSize: '0.85rem', color: '#6ee7b7' }}>
                    chrome://extensions
                  </code>
                  <button
                    onClick={handleCopy}
                    className="btn btn-primary"
                    style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                  >
                    {copied ? <Check style={{ width: '12px', height: '12px' }} /> : <Copy style={{ width: '12px', height: '12px' }} />}
                    {copied ? 'Copied!' : 'Copy URL'}
                  </button>
                </div>
              </div>
            </div>

            {/* Step 3 */}
            <div
              style={{
                background: 'rgba(255, 255, 255, 0.03)',
                border: '1px solid var(--border-color)',
                borderRadius: '8px',
                padding: '14px 18px',
                display: 'flex',
                gap: '14px',
                alignItems: 'flex-start'
              }}
            >
              <span className="badge" style={{ background: 'rgba(16, 185, 129, 0.2)', color: '#6ee7b7', border: '1px solid rgba(16, 185, 129, 0.3)' }}>
                STEP 3
              </span>
              <div style={{ flex: 1 }}>
                <h4 style={{ fontSize: '0.85rem', fontWeight: 700, color: '#ffffff', margin: '0 0 4px 0' }}>
                  Turn ON Developer Mode & Click &quot;Load unpacked&quot;
                </h4>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', margin: 0 }}>
                  1. Toggle the <strong>Developer mode</strong> switch in the top-right corner.<br />
                  2. Click the <strong>Load unpacked</strong> button in the top-left corner and select the extracted folder.
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div
          style={{
            padding: '16px 24px',
            borderTop: '1px solid var(--border-color)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            background: 'rgba(0, 0, 0, 0.2)'
          }}
        >
          <a
            href="/privacy-shield-extension.zip"
            download
            className="btn btn-ghost"
            style={{ fontSize: '0.8rem', textDecoration: 'none' }}
          >
            <Download style={{ width: '14px', height: '14px' }} />
            Download Package (.ZIP)
          </a>

          <div style={{ display: 'flex', gap: '10px' }}>
            <button
              onClick={() => window.postMessage({ type: 'PRIVACY_SHIELD_PING_REQUEST' }, '*')}
              className="btn btn-ghost"
              style={{ fontSize: '0.8rem' }}
            >
              <RefreshCw style={{ width: '14px', height: '14px' }} />
              Check Status
            </button>
            <button
              onClick={onClose}
              className="btn btn-primary"
              style={{ fontSize: '0.8rem' }}
            >
              {isExtensionActive ? 'Done' : 'Got it, loading extension'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
