export function clampPercent(v: number, min = 0, max = 100): number {
  if (Number.isNaN(v)) return min;
  return Math.min(max, Math.max(min, v));
}

export function safeDivide(a: number, b: number): number {
  if (!b) return 0;
  return a / b;
}
