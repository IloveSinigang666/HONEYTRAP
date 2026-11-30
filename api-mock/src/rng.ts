/** Seeded deterministic PRNG utilities — reproducible synthetic telemetry. */

export type Rng = () => number;

export function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick<T>(rng: Rng, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)] as T;
}

export function randInt(rng: Rng, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

export function chance(rng: Rng, p: number): boolean {
  return rng() < p;
}

export interface Weighted {
  weight: number;
}

export function weightedPick<T extends Weighted>(rng: Rng, items: readonly T[]): T {
  const total = items.reduce((s, it) => s + it.weight, 0);
  let r = rng() * total;
  for (const it of items) {
    r -= it.weight;
    if (r <= 0) return it;
  }
  return items[items.length - 1] as T;
}

/** Integer in [min, max], biased toward `min` as k grows. */
export function skewLow(rng: Rng, min: number, max: number, k = 2): number {
  const r = Math.pow(rng(), k);
  return Math.round(min + r * (max - min));
}

export function randFloat(rng: Rng, min: number, max: number, decimals = 2): number {
  const v = min + rng() * (max - min);
  const f = Math.pow(10, decimals);
  return Math.round(v * f) / f;
}

export function hexId(rng: Rng, len: number): string {
  let s = '';
  for (let i = 0; i < len; i++) s += '0123456789ABCDEF'[Math.floor(rng() * 16)];
  return s;
}

export function sha256Like(rng: Rng): string {
  let s = '';
  for (let i = 0; i < 64; i++) s += '0123456789abcdef'[Math.floor(rng() * 16)];
  return s;
}
