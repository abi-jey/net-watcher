// Axis scales and labels for time charts. Ticks land on round values
// (1, 2, 2.5 or 5 times a power of ten) so a reader can interpolate a bar
// between grid lines; peaks themselves are rarely round.

/** Scale is a zero-based value axis: its top, its tick values and how to print them. */
export interface Scale { max: number; ticks: number[]; format: (value: number) => string }

const byteUnits = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

/** niceStep returns the smallest round step that splits peak into at most `intervals` parts. */
export function niceStep(peak: number, intervals: number, integer = false): number {
  const raw = peak / intervals;
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  for (const factor of [1, 2, 2.5, 5, 10]) {
    const step = factor * magnitude;
    if (step >= raw && (!integer || Number.isInteger(step))) return step;
  }
  return Math.max(1, 10 * magnitude);
}

/** niceTicks picks the tick set whose top sits closest above peak, preferring more ticks on a tie. */
export function niceTicks(peak: number, maxIntervals = 5, integer = false): number[] {
  let best: number[] = [];
  for (let intervals = Math.min(3, maxIntervals); intervals <= maxIntervals; intervals++) {
    const step = niceStep(peak, intervals, integer);
    const count = Math.max(1, Math.ceil(peak / step - 1e-9));
    const ticks = Array.from({ length: count + 1 }, (_, index) => Number((index * step).toPrecision(12)));
    // On a tie the denser set wins: small bars under a tall one are easier
    // to read against more grid lines.
    if (!best.length || ticks[ticks.length - 1] <= best[best.length - 1]) best = ticks;
  }
  return best;
}

const trim = (value: number) => Number(value.toFixed(2)).toLocaleString();

/** countScale builds an axis for event counts, compact (12k) once ticks reach ten thousand. */
export function countScale(peak: number, maxIntervals = 5): Scale {
  const ticks = niceTicks(Math.max(1, peak), maxIntervals, true);
  const max = ticks[ticks.length - 1];
  const [size, suffix] = max >= 1e9 ? [1e9, 'B'] : max >= 1e6 ? [1e6, 'M'] : max >= 1e4 ? [1e3, 'k'] : [1, ''];
  return { max, ticks, format: value => size === 1 || value === 0 ? value.toLocaleString() : `${trim(value / size)}${suffix}` };
}

/** byteScale builds an axis for byte totals with every tick in one binary unit, so labels read alike. */
export function byteScale(peak: number, maxIntervals = 5): Scale {
  peak = Math.max(1, peak);
  let unit = 0;
  while (unit < byteUnits.length - 1 && peak >= 1024 ** (unit + 1)) unit++;
  const size = 1024 ** unit;
  const ticks = niceTicks(peak / size, maxIntervals, unit === 0).map(tick => tick * size);
  return { max: ticks[ticks.length - 1], ticks, format: value => value === 0 ? '0' : `${trim(value / size)} ${byteUnits[unit]}` };
}

const bucketUnits: Record<string, [string, number]> = { min: ['minute', 60_000], hour: ['hour', 3_600_000], day: ['day', 86_400_000], week: ['week', 604_800_000] };

/** bucket reads the server's bucket size ("2hour", "5min") as words and milliseconds. */
export function bucket(size: string): { label: string; millis: number } | undefined {
  const match = /^(\d+)(min|hour|day|week)$/.exec(size);
  if (!match) return undefined;
  const amount = Number(match[1]);
  const [unit, millis] = bucketUnits[match[2]];
  return { label: `${amount} ${unit}${amount === 1 ? '' : 's'}`, millis: amount * millis };
}

/** labelStride returns how many bars apart time labels go so each gets at least minGap pixels. */
export function labelStride(slot: number, minGap = 56): number {
  const needed = Math.ceil(minGap / Math.max(1, slot));
  return [1, 2, 3, 4, 6, 8, 12, 24, 48].find(stride => stride >= needed) ?? needed;
}
