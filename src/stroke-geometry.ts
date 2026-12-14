// Pressure-stroke geometry shared by the server SVG export (annotations-api.ts)
// and the sandboxed frame script (annotations-ui.ts).
//
// The frame script is a string, so these functions are injected into it with
// Function.prototype.toString(). Keep every function here SELF-CONTAINED:
// no nested functions or closures (the bundler's keep-names pass wraps those in
// a module-level helper that does not exist inside the frame), and no reference
// to anything outside the function body.

export interface PressurePoint {
  x: number;
  y: number;
  p?: number;
}

// A pressure stroke is a filled outline plus a round-joined edge of this
// fraction of the base width; the edge gives round caps and a minimum width.
export const RIBBON_EDGE = 0.3;

// Outline of a variable-width stroke. Total width at a point is
// width * (0.3 + 1.4 * pressure): 0.3x at zero pressure, 1x at 0.5, 1.7x at 1.
export function strokeRibbonD(pts: PressurePoint[], width: number): string {
  const n = pts ? pts.length : 0;
  if (n === 0) return "";
  const raw: number[] = [];
  for (let i = 0; i < n; i += 1) {
    const p = pts[i].p;
    raw.push(typeof p === "number" && p >= 0 ? (p > 1 ? 1 : p) : 0.5);
  }
  // Half-widths of the filled outline, with pressure smoothed over neighbours
  // so a single noisy sample does not make a lump.
  const hs: number[] = [];
  for (let i = 0; i < n; i += 1) {
    const a = raw[i > 0 ? i - 1 : i];
    const b = raw[i < n - 1 ? i + 1 : i];
    hs.push(0.7 * width * ((a + 2 * raw[i] + b) / 4));
  }
  if (n === 1) {
    const h = Math.round(hs[0] * 10) / 10;
    return `M ${pts[0].x - h} ${pts[0].y} L ${pts[0].x + h} ${pts[0].y}`;
  }
  let left = "";
  let right = "";
  let nx = 0;
  let ny = 1;
  for (let i = 0; i < n; i += 1) {
    const prev = pts[i > 0 ? i - 1 : i];
    const next = pts[i < n - 1 ? i + 1 : i];
    const dx = next.x - prev.x;
    const dy = next.y - prev.y;
    const len = Math.sqrt(dx * dx + dy * dy);
    if (len > 0) {
      nx = -dy / len;
      ny = dx / len;
    }
    const lx = Math.round((pts[i].x + nx * hs[i]) * 10) / 10;
    const ly = Math.round((pts[i].y + ny * hs[i]) * 10) / 10;
    const rx = Math.round((pts[i].x - nx * hs[i]) * 10) / 10;
    const ry = Math.round((pts[i].y - ny * hs[i]) * 10) / 10;
    left += `${i === 0 ? "M" : " L"} ${lx} ${ly}`;
    right = ` L ${rx} ${ry}${right}`;
  }
  return `${left}${right} Z`;
}

// Ramer-Douglas-Peucker on position and pressure, then a uniform downsample
// if the result is still over `max`. Keeps the first and last point.
export function simplifyStroke<T extends PressurePoint>(
  pts: T[],
  epsilon: number,
  max: number,
): T[] {
  const n = pts.length;
  if (n < 3) return pts.slice();
  const keep: boolean[] = [];
  for (let i = 0; i < n; i += 1) keep.push(i === 0 || i === n - 1);
  const stack: number[] = [0, n - 1];
  const epsSq = epsilon * epsilon;
  while (stack.length > 0) {
    const b = stack.pop() as number;
    const a = stack.pop() as number;
    if (b - a < 2) continue;
    const ax = pts[a].x;
    const ay = pts[a].y;
    const dx = pts[b].x - ax;
    const dy = pts[b].y - ay;
    const lenSq = dx * dx + dy * dy;
    const pa = typeof pts[a].p === "number" ? (pts[a].p as number) : 0.5;
    const pb = typeof pts[b].p === "number" ? (pts[b].p as number) : 0.5;
    let worst = 0;
    let idx = -1;
    for (let i = a + 1; i < b; i += 1) {
      let t =
        lenSq > 0 ? ((pts[i].x - ax) * dx + (pts[i].y - ay) * dy) / lenSq : 0;
      if (t < 0) t = 0;
      else if (t > 1) t = 1;
      const ex = pts[i].x - (ax + t * dx);
      const ey = pts[i].y - (ay + t * dy);
      const pi = typeof pts[i].p === "number" ? (pts[i].p as number) : 0.5;
      // 0.05 of pressure counts like 0.4px of position error.
      const ep = (pi - (pa + (pb - pa) * ((i - a) / (b - a)))) * 8;
      const d = ex * ex + ey * ey + ep * ep;
      if (d > worst) {
        worst = d;
        idx = i;
      }
    }
    if (idx !== -1 && worst > epsSq) {
      keep[idx] = true;
      stack.push(a, idx, idx, b);
    }
  }
  const out: T[] = [];
  for (let i = 0; i < n; i += 1) if (keep[i]) out.push(pts[i]);
  if (out.length <= max || max < 2) return out;
  const thin: T[] = [];
  const step = (out.length - 1) / (max - 1);
  for (let i = 0; i < max; i += 1) thin.push(out[Math.round(i * step)]);
  return thin;
}
