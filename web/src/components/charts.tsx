import { useLayoutEffect, useRef, useState, type KeyboardEvent, type PointerEvent, type RefObject } from 'react';
import type { HostTotal, TimelinePoint, TimelineResponse } from '../lib/api.ts';
import { bytes, count } from '../lib/format.ts';
import { bucket, byteScale, countScale, labelStride } from '../lib/scale.ts';

const DAY = 86_400_000;
const HEIGHT = 200, TOP = 12, AXIS = 36, RIGHT = 12, GAP = 2, RADIUS = 4, MAX_BAR = 24;
// 24-hour locales need minutes to read as a time ("19:00"); 12-hour ones
// read fine without ("7 PM").
const hour12 = new Intl.DateTimeFormat(undefined, { hour: 'numeric' }).resolvedOptions().hour12 ?? false;

const clock = (date: Date) => date.toLocaleTimeString(undefined, hour12 && date.getMinutes() === 0 ? { hour: 'numeric' } : { hour: 'numeric', minute: '2-digit' });
const day = (date: Date) => date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });

function range(start: Date, millis: number): string {
  if (millis >= DAY) return millis > DAY ? `${day(start)} – ${day(new Date(start.getTime() + millis - 1))}` : day(start);
  const end = new Date(start.getTime() + millis);
  return `${day(start)}, ${start.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })} – ${end.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}`;
}

/** column outlines a bar with a rounded data end and a square foot on the baseline. */
function column(x: number, y: number, width: number, height: number): string {
  const r = Math.min(RADIUS, width / 2, height);
  return `M${x},${y + height}V${y + r}A${r},${r} 0 0 1 ${x + r},${y}H${x + width - r}A${r},${r} 0 0 1 ${x + width},${y + r}V${y + height}Z`;
}

function useWidth<T extends HTMLElement>(): [RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    setWidth(element.clientWidth);
    const observer = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width)));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}

/** TimelineChart draws a column per time bucket at its container's real width; bytes stack in under out. */
export function TimelineChart({ timeline, metric }: { timeline: TimelineResponse; metric: 'eventCount' | 'bytes' }) {
  const points = timeline.data ?? [];
  const [ref, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const span = bucket(timeline.bucketSize);
  const millis = span?.millis ?? (points.length > 1 ? Date.parse(points[1].timestamp) - Date.parse(points[0].timestamp) : 3_600_000);
  const isBytes = metric === 'bytes';
  const value = (point: TimelinePoint) => isBytes ? point.bytesIn + point.bytesOut : point.eventCount;
  const format = isBytes ? bytes : (total: number) => total.toLocaleString();
  const scale = isBytes ? byteScale(Math.max(0, ...points.map(value))) : countScale(Math.max(0, ...points.map(value)));
  const events = points.reduce((total, point) => total + point.eventCount, 0);

  // The gutter fits the widest tick label (11px text is about 6.4px a glyph).
  const left = Math.ceil(Math.max(...scale.ticks.map(tick => scale.format(tick).length)) * 6.4) + 12;
  const baseline = HEIGHT - AXIS;
  const plot = baseline - TOP;
  const slot = Math.max(1, (width - RIGHT - left) / Math.max(1, points.length));
  const bar = Math.max(2, Math.min(MAX_BAR, slot - GAP * 2));
  const center = (index: number) => left + slot * (index + 0.5);
  const height = (amount: number) => amount > 0 ? Math.max(1, (amount / scale.max) * plot) : 0;
  // Buckets are epoch-aligned, so the first can start before the window and
  // the last is still filling; both hold only part of a bar's worth.
  const windowStart = Date.parse(timeline.startTime), windowEnd = Date.parse(timeline.endTime);
  const note = (start: string) => {
    const at = Date.parse(start);
    return at + millis > windowEnd ? ' · so far' : at < windowStart ? ` · from ${clock(new Date(windowStart))}` : '';
  };

  // Labels go every `stride` bars, phased onto round clock times when the
  // window starts between them; the first label of each day carries the date.
  const stride = labelStride(slot);
  const strideMinutes = (stride * millis) / 60_000;
  const phase = millis >= DAY ? 0 : Math.max(0, points.findIndex((point, index) => {
    const date = new Date(point.timestamp);
    return index < stride && (date.getHours() * 60 + date.getMinutes()) % strideMinutes === 0;
  }));
  let lastDay = '';
  const labels = points.flatMap((point, index) => {
    if (index < phase || (index - phase) % stride) return [];
    const date = new Date(point.timestamp);
    if (millis >= DAY) return [{ index, time: day(date), date: '' }];
    const today = date.toDateString();
    const label = { index, time: clock(date), date: today !== lastDay ? day(date) : '' };
    lastDay = today;
    return [label];
  });

  const current = active !== null && active < points.length ? active : null;
  const point = current !== null ? points[current] : undefined;

  const pick = (event: PointerEvent<HTMLDivElement>) => {
    const index = Math.floor((event.clientX - event.currentTarget.getBoundingClientRect().left - left) / slot);
    setActive(index >= 0 && index < points.length ? index : null);
  };
  const step = (event: KeyboardEvent<HTMLDivElement>) => {
    const last = points.length - 1;
    if (event.key === 'Escape') { setActive(null); return; }
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    setActive(previous => {
      const at = previous !== null && previous <= last ? previous : null;
      const next = event.key === 'Home' ? 0 : event.key === 'End' ? last : event.key === 'ArrowLeft' ? (at ?? last + 1) - 1 : (at ?? -1) + 1;
      return Math.max(0, Math.min(last, next));
    });
  };

  const summary = `${isBytes ? 'Traffic' : 'Events'} per ${span?.label ?? 'bucket'}, peaking at ${format(Math.max(0, ...points.map(value)))}. Use the arrow keys to read each bar.`;
  const tipAt = point ? center(current!) : 0;
  const tipStyle = tipAt < width / 2 ? { left: tipAt + bar / 2 + 10 } : { right: width - (tipAt - bar / 2 - 10) };

  return (
    <figure className="timeline-chart">
      <div ref={ref} className="timeline" tabIndex={0} role="group" aria-roledescription="chart" aria-label={summary}
        onPointerMove={pick} onPointerLeave={() => setActive(null)} onKeyDown={step} onBlur={() => setActive(null)}>
        {width > 0 && (
          <svg className="chart" width={width} height={HEIGHT} viewBox={`0 0 ${width} ${HEIGHT}`} aria-hidden="true">
            {current !== null && <rect className="column-hover" x={left + slot * current + 1} y={TOP - 6} width={Math.max(1, slot - 2)} height={plot + 6} rx={RADIUS} />}
            {scale.ticks.map(tick => {
              const y = Math.round(baseline - (tick / scale.max) * plot) + 0.5;
              return (
                <g key={tick}>
                  <line className={tick === 0 ? 'baseline' : 'grid-line'} x1={left} x2={width - RIGHT} y1={y} y2={y} />
                  <text className="axis" x={left - 8} y={y} dominantBaseline="middle" textAnchor="end">{scale.format(tick)}</text>
                </g>
              );
            })}
            {points.map((point, index) => {
              const x = center(index) - bar / 2;
              const className = note(point.timestamp) ? ' partial' : '';
              const total = value(point);
              const h = height(total);
              if (!h) return null;
              if (!isBytes) return <path key={point.timestamp} className={`seg${className}`} d={column(x, baseline - h, bar, h)} />;
              // The column's top marks the total; in and out split it in
              // proportion. A surface-colored gap separates them only when both
              // are tall enough to survive it, and it comes out of the upper one.
              const inbound = (h * point.bytesIn) / total, outbound = h - inbound;
              const gap = inbound >= 2 && outbound >= GAP + 1 ? GAP : 0;
              return (
                <g key={point.timestamp} className={className.trim() || undefined}>
                  {inbound >= 0.5 && (outbound >= 0.5
                    ? <rect className="seg" x={x} y={baseline - inbound} width={bar} height={inbound} />
                    : <path className="seg" d={column(x, baseline - inbound, bar, inbound)} />)}
                  {outbound >= 0.5 && <path className="seg out" d={column(x, baseline - h, bar, outbound - gap)} />}
                </g>
              );
            })}
            {labels.map(label => (
              <g key={label.index}>
                <text className="axis" x={center(label.index)} y={baseline + 17} textAnchor="middle">{label.time}</text>
                {label.date && <text className="axis day" x={center(label.index)} y={baseline + 31} textAnchor="middle">{label.date}</text>}
              </g>
            ))}
          </svg>
        )}
        {point && (
          <div className="chart-tip" style={{ top: TOP - 6, ...tipStyle }}>
            <div className="head">{range(new Date(point.timestamp), millis)}{note(point.timestamp)}</div>
            <div className="rows">
              {isBytes ? (
                <>
                  <i className="key" /><strong>{bytes(point.bytesIn)}</strong><span>in</span>
                  <i className="key out" /><strong>{bytes(point.bytesOut)}</strong><span>out</span>
                  <i className="total" /><strong className="total">{bytes(point.bytesIn + point.bytesOut)}</strong><span className="total">total</span>
                </>
              ) : (
                <><i className="key" /><strong>{point.eventCount.toLocaleString()}</strong><span>{point.eventCount === 1 ? 'event' : 'events'}</span></>
              )}
            </div>
          </div>
        )}
        <div className="visually-hidden" aria-live="polite">
          {point && `${range(new Date(point.timestamp), millis)}: ${isBytes ? `${bytes(point.bytesIn)} in, ${bytes(point.bytesOut)} out` : `${point.eventCount.toLocaleString()} events`}`}
        </div>
      </div>
      <figcaption className="chart-foot">
        <span className="chart-legend">
          {isBytes ? (
            <>
              <span><i className="key" />In <strong>{bytes(timeline.totalIn)}</strong></span>
              <span><i className="key out" />Out <strong>{bytes(timeline.totalOut)}</strong></span>
            </>
          ) : <span><strong>{events.toLocaleString()}</strong> {events === 1 ? 'event' : 'events'}</span>}
        </span>
        {span && <span className="muted">{span.label} per bar</span>}
      </figcaption>
    </figure>
  );
}

export function HostBars({ hosts, metric, link }: { hosts: HostTotal[]; metric: 'events' | 'traffic'; link?: (host: string) => string }) {
  const value = (host: HostTotal) => metric === 'events' ? host.eventCount : host.byteCount;
  const peak = Math.max(1, ...hosts.map(value));
  return (
    <div className="hbar">
      {hosts.map(host => (
        <div key={host.host} style={{ display: 'contents' }}>
          {link ? <a className="name mono" title={`Show events for ${host.host}`} href={link(host.host)}>{host.host}</a> : <span className="name mono" title={host.host}>{host.host}</span>}
          <span className="muted small">{metric === 'events' ? count(host.eventCount) : bytes(host.byteCount)}</span>
          <span className="track"><span style={{ width: `${(value(host) / peak) * 100}%` }} /></span>
        </div>
      ))}
    </div>
  );
}
