import { useMemo } from 'react';
import { encodeQrMatrix } from '../utils/qrCode.ts';

export interface QrCodeSvgProps {
  value: string;
  sizePx?: number;
  ariaLabel?: string;
}

/**
 * Renders a standards-compliant ISO/IEC 18004 QR code inline as SVG with zero external CDNs.
 * Uses strict black-on-white modules with a 4-module quiet zone for camera legibility in Light & Dark modes.
 */
export function QrCodeSvg({
  value,
  sizePx = 208,
  ariaLabel = 'Device pairing QR code',
}: QrCodeSvgProps) {
  const qr = useMemo(() => {
    try {
      return encodeQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);

  if (!qr) {
    return (
      <div className="yg-qr-fallback m3-type-body-small yg-muted">
        QR payload too long to render.
      </div>
    );
  }

  const totalUnits = qr.size + qr.quietZone * 2;
  return (
    <div className="yg-qr-frame">
      <svg
        role="img"
        aria-label={ariaLabel}
        width={sizePx}
        height={sizePx}
        viewBox={`0 0 ${totalUnits} ${totalUnits}`}
        shapeRendering="crispEdges"
        data-qr-version={qr.version}
        data-qr-size={qr.size}
      >
        <rect x="0" y="0" width={totalUnits} height={totalUnits} fill="#ffffff" />
        <path d={qr.svgPath} fill="#000000" />
      </svg>
    </div>
  );
}
