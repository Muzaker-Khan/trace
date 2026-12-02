// Small SVG charts, written here instead of taken from a charting library:
// four chart shapes don't justify a large dependency in a security tool.
// Colours come from CSS variables, so charts follow the light and dark themes.

import { num } from "../lib/format";
import { SEVERITIES } from "../lib/types";
import { Empty } from "./ui";

const W = 520;
const H = 240;
const M = { l: 44, r: 12, t: 12, b: 34 };
const SERIES = ["var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)", "var(--c5)", "var(--c6)"];

export interface Series {
  name: string;
  points: Array<[number, number]>;
}

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const mag = 10 ** Math.floor(Math.log10(v));
  return Math.ceil((v * 1.1) / mag) * mag;
}

function fmt(v: number): string {
  if (Math.abs(v) >= 10_000) return `${Math.round(v / 1000)}k`;
  if (Math.abs(v) >= 100) return String(Math.round(v));
  return String(Math.round(v * 100) / 100);
}

export function LineChart({ series, xLabel, yLabel, ideal = false }: { series: Series[]; xLabel: string; yLabel: string; ideal?: boolean }) {
  const pts = series.flatMap((s) => s.points);
  if (pts.length === 0) return <Empty title="No data yet" />;
  const xs = [...new Set(pts.map(([x]) => x))].sort((a, b) => a - b);
  const xMin = xs[0];
  const xMax = xs[xs.length - 1] === xMin ? xMin + 1 : xs[xs.length - 1];
  const yMax = niceMax(Math.max(...pts.map(([, y]) => y), ideal ? xMax : 0));
  const sx = (x: number) => M.l + ((x - xMin) / (xMax - xMin)) * (W - M.l - M.r);
  const sy = (y: number) => H - M.b - (y / yMax) * (H - M.t - M.b);

  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${yLabel} by ${xLabel}`}>
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}>
            <line x1={M.l} x2={W - M.r} y1={sy(f * yMax)} y2={sy(f * yMax)} className="chart-grid" />
            <text x={M.l - 6} y={sy(f * yMax) + 4} textAnchor="end" className="chart-tick">
              {fmt(f * yMax)}
            </text>
          </g>
        ))}
        {xs.map((x) => (
          <text key={x} x={sx(x)} y={H - M.b + 15} textAnchor="middle" className="chart-tick">
            {fmt(x)}
          </text>
        ))}
        <text x={(M.l + W - M.r) / 2} y={H - 4} textAnchor="middle" className="chart-label">
          {xLabel}
        </text>
        <text transform={`translate(11 ${(M.t + H - M.b) / 2}) rotate(-90)`} textAnchor="middle" className="chart-label">
          {yLabel}
        </text>
        {ideal && <line x1={sx(xMin)} y1={sy(xMin)} x2={sx(xMax)} y2={sy(Math.min(xMax, yMax))} className="chart-ideal" />}
        {series.map((s, i) => {
          const sorted = [...s.points].sort((a, b) => a[0] - b[0]);
          const color = SERIES[i % SERIES.length];
          return (
            <g key={s.name}>
              <path d={sorted.map(([x, y], j) => `${j === 0 ? "M" : "L"}${sx(x)},${sy(y)}`).join(" ")} fill="none" stroke={color} strokeWidth={2} />
              {sorted.map(([x, y]) => (
                <circle key={x} cx={sx(x)} cy={sy(y)} r={3} fill={color}>
                  <title>{`${s.name}: ${fmt(x)} → ${fmt(y)}`}</title>
                </circle>
              ))}
            </g>
          );
        })}
      </svg>
      <figcaption className="chart-legend">
        {ideal && (
          <span>
            <i className="swatch swatch-ideal" />
            ideal (linear)
          </span>
        )}
        {series.map((s, i) => (
          <span key={s.name}>
            <i className="swatch" style={{ background: SERIES[i % SERIES.length] }} />
            {s.name}
          </span>
        ))}
      </figcaption>
    </figure>
  );
}

export function BarChart({ bars, yLabel, max }: { bars: Array<{ label: string; value: number }>; yLabel: string; max?: number }) {
  if (bars.length === 0) return <Empty title="No data yet" />;
  const yMax = max ?? niceMax(Math.max(...bars.map((b) => b.value)));
  const slot = (W - M.l - M.r) / bars.length;
  const sy = (y: number) => H - M.b - (y / yMax) * (H - M.t - M.b);
  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={yLabel}>
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line x1={M.l} x2={W - M.r} y1={sy(f * yMax)} y2={sy(f * yMax)} className="chart-grid" />
            <text x={M.l - 6} y={sy(f * yMax) + 4} textAnchor="end" className="chart-tick">
              {fmt(f * yMax)}
            </text>
          </g>
        ))}
        {bars.map((b, i) => {
          const x = M.l + i * slot + slot * 0.2;
          const w = slot * 0.6;
          return (
            <g key={b.label}>
              <rect x={x} y={sy(b.value)} width={w} height={H - M.b - sy(b.value)} fill={SERIES[i % SERIES.length]} rx={3}>
                <title>{`${b.label}: ${fmt(b.value)}`}</title>
              </rect>
              <text x={x + w / 2} y={sy(b.value) - 5} textAnchor="middle" className="chart-value">
                {fmt(b.value)}
              </text>
              <text x={x + w / 2} y={H - M.b + 15} textAnchor="middle" className="chart-tick">
                {b.label}
              </text>
            </g>
          );
        })}
        <text transform={`translate(11 ${(M.t + H - M.b) / 2}) rotate(-90)`} textAnchor="middle" className="chart-label">
          {yLabel}
        </text>
      </svg>
    </figure>
  );
}

/** Alerts over time, stacked by severity. */
export function SeverityTrend({ buckets, unit }: { buckets: Array<{ t: string; bySeverity: Record<string, number> }>; unit: "hour" | "day" }) {
  const totals = buckets.map((b) => Object.values(b.bySeverity).reduce((a, n) => a + n, 0));
  if (totals.every((n) => n === 0)) return <Empty title="No alerts in this period" icon="check" />;
  const yMax = niceMax(Math.max(1, ...totals));
  const slot = (W - M.l - M.r) / Math.max(1, buckets.length);
  const sy = (y: number) => H - M.b - (y / yMax) * (H - M.t - M.b);
  const order = [...SEVERITIES].reverse(); // lowest at the bottom
  const tickEvery = Math.max(1, Math.ceil(buckets.length / 8));
  const tick = (iso: string) =>
    unit === "day"
      ? new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" })
      : new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Alerts per ${unit} by severity`}>
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line x1={M.l} x2={W - M.r} y1={sy(f * yMax)} y2={sy(f * yMax)} className="chart-grid" />
            <text x={M.l - 6} y={sy(f * yMax) + 4} textAnchor="end" className="chart-tick">
              {fmt(f * yMax)}
            </text>
          </g>
        ))}
        {buckets.map((b, i) => {
          let acc = 0;
          const x = M.l + i * slot + slot * 0.14;
          const w = Math.max(1, slot * 0.72);
          return (
            <g key={b.t}>
              {order.map((sev) => {
                const n = b.bySeverity[sev] ?? 0;
                if (!n) return null;
                const y0 = sy(acc);
                acc += n;
                return (
                  <rect key={sev} x={x} y={sy(acc)} width={w} height={y0 - sy(acc)} fill={`var(--sev-${sev})`}>
                    <title>{`${tick(b.t)} — ${sev}: ${n}`}</title>
                  </rect>
                );
              })}
              {i % tickEvery === 0 && (
                <text x={x + w / 2} y={H - M.b + 15} textAnchor="middle" className="chart-tick">
                  {tick(b.t)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="chart-legend">
        {SEVERITIES.map((sev) => (
          <span key={sev}>
            <i className="swatch" style={{ background: `var(--sev-${sev})` }} />
            {sev === "informational" ? "info" : sev}
          </span>
        ))}
      </figcaption>
    </figure>
  );
}

/** Ranked horizontal bars: "which tools show up in alerts most". */
export function RankBars({ items, onPick }: { items: Array<{ name: string; count: number }>; onPick?: (name: string) => void }) {
  if (items.length === 0) return <Empty title="Nothing in this period" />;
  const max = Math.max(...items.map((i) => i.count));
  return (
    <ul className="rank">
      {items.map((i) => (
        <li key={i.name}>
          {onPick ? (
            <button type="button" className="rank-name link" onClick={() => onPick(i.name)}>
              {i.name}
            </button>
          ) : (
            <span className="rank-name">{i.name}</span>
          )}
          <span className="rank-track" aria-hidden="true">
            <span className="rank-fill" style={{ width: `${Math.max(3, (i.count / max) * 100)}%` }} />
          </span>
          <span className="rank-count">{num(i.count)}</span>
        </li>
      ))}
    </ul>
  );
}

/** A proportional strip: open incidents by severity, findings by severity. */
export function SeverityStrip({ bySeverity }: { bySeverity: Record<string, number> }) {
  const total = SEVERITIES.reduce((n, s) => n + (bySeverity[s] ?? 0), 0);
  if (total === 0) return null;
  return (
    <div className="strip" role="img" aria-label={SEVERITIES.filter((s) => bySeverity[s]).map((s) => `${bySeverity[s]} ${s}`).join(", ")}>
      {SEVERITIES.filter((s) => bySeverity[s]).map((s) => (
        <span key={s} style={{ flexGrow: bySeverity[s], background: `var(--sev-${s})` }} title={`${bySeverity[s]} ${s}`} />
      ))}
    </div>
  );
}
