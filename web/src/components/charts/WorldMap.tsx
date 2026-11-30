/** Minimalist dot-bubble world map over bundled Natural Earth-derived polygons. */

import { useMemo, useRef, useState } from 'react';
import worldRaw from '@/assets/world-countries.json';
import type { GeoBucket } from '@honeypot/shared';
import { fmtNum } from '@/lib/format';

const W = 720;
const H = 360;

interface RawFeature {
  properties?: { name?: string };
  geometry: { type: string; coordinates: unknown };
}

function project(lon: number, lat: number): [number, number] {
  return [(lon + 180) * (W / 360), (90 - lat) * (H / 180)];
}

function ringsToPaths(geom: { type: string; coordinates: unknown }): string[] {
  const raw = geom.coordinates as unknown;
  const polys: number[][][][] =
    geom.type === 'Polygon'
      ? [raw as number[][][]]
      : geom.type === 'MultiPolygon'
        ? (raw as number[][][][])
        : [];
  const paths: string[] = [];
  for (const poly of polys) {
    const outer = poly[0];
    if (!outer || outer.length < 3) continue;
    let d = '';
    for (let i = 0; i < outer.length; i++) {
      const [x, y] = project(outer[i][0], outer[i][1]);
      d += `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
    }
    paths.push(`${d}Z`);
  }
  return paths;
}

export function WorldMap({ buckets }: { buckets: GeoBucket[] }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<{ x: number; y: number; bucket: GeoBucket } | null>(null);

  const paths = useMemo(() => {
    const out: string[] = [];
    const features = (worldRaw as unknown as { features: RawFeature[] }).features;
    for (const f of features) {
      if (f.properties?.name === 'Antarctica') continue;
      out.push(...ringsToPaths(f.geometry));
    }
    return out;
  }, []);

  const max = Math.max(1, ...buckets.map((b) => b.count));

  return (
    <div ref={containerRef} className="relative" onMouseLeave={() => setTip(null)}>
      <svg viewBox="0 12 720 302" className="block w-full" role="img" aria-label="Approximate geographic distribution of source activity">
        <g fill="#E3E9F0" stroke="#FFFFFF" strokeWidth={0.4}>
          {paths.map((d, i) => (
            <path key={i} d={d} />
          ))}
        </g>
        {buckets.map((b) => {
          const [x, y] = project(b.longitude, b.latitude);
          const r = 2.5 + Math.sqrt(b.count / max) * 13;
          return (
            <circle
              key={b.countryCode}
              cx={x}
              cy={y}
              r={r}
              fill="#284C73"
              fillOpacity={0.3}
              stroke="#284C73"
              strokeWidth={1}
              className="cursor-default"
              onMouseEnter={(e) => {
                const rect = containerRef.current?.getBoundingClientRect();
                if (rect) setTip({ x: e.clientX - rect.left, y: e.clientY - rect.top, bucket: b });
              }}
            />
          );
        })}
      </svg>
      {tip && (
        <div
          className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-[calc(100%+12px)] whitespace-nowrap rounded-lg border border-line bg-white px-3 py-2 text-xs shadow-pop"
          style={{ left: tip.x, top: tip.y }}
        >
          <div className="font-medium text-ink">
            {tip.bucket.country} <span className="mono text-ink-faint">{tip.bucket.countryCode}</span>
          </div>
          <div className="mt-0.5 text-ink-muted">
            <span className="font-medium tabular-nums text-ink">{fmtNum(tip.bucket.count)}</span> interactions · approx. attribution
          </div>
        </div>
      )}
    </div>
  );
}
