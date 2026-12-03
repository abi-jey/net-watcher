import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bucket, byteScale, countScale, labelStride, niceTicks } from './scale.ts';

const GiB = 1024 ** 3;

test('ticks land on round values just above the peak', () => {
  assert.deepEqual(niceTicks(10.8), [0, 2.5, 5, 7.5, 10, 12.5]);
  assert.deepEqual(niceTicks(4321), [0, 1000, 2000, 3000, 4000, 5000]);
  assert.deepEqual(niceTicks(100), [0, 20, 40, 60, 80, 100]);
  assert.deepEqual(niceTicks(9.9), [0, 2, 4, 6, 8, 10]);
  assert.deepEqual(niceTicks(0.3), [0, 0.1, 0.2, 0.3]);
});

test('count ticks stay whole and turn compact at ten thousand', () => {
  assert.deepEqual(countScale(3).ticks, [0, 1, 2, 3]);
  assert.deepEqual(countScale(0).ticks, [0, 1]);
  const large = countScale(23_456);
  assert.deepEqual(large.ticks, [0, 5000, 10_000, 15_000, 20_000, 25_000]);
  assert.equal(large.format(25_000), '25k');
  assert.equal(large.format(0), '0');
  assert.equal(countScale(4321).format(2000), (2000).toLocaleString());
});

test('byte ticks share one unit', () => {
  const scale = byteScale(10.8 * GiB);
  assert.equal(scale.max, 12.5 * GiB);
  assert.deepEqual(scale.ticks.map(scale.format), ['0', '2.5 GiB', '5 GiB', '7.5 GiB', '10 GiB', '12.5 GiB']);
  assert.deepEqual(byteScale(700).ticks, [0, 250, 500, 750]);
  assert.equal(byteScale(0).max, 1);
});

test('bucket sizes read as words and milliseconds', () => {
  assert.deepEqual(bucket('2hour'), { label: '2 hours', millis: 7_200_000 });
  assert.deepEqual(bucket('1hour'), { label: '1 hour', millis: 3_600_000 });
  assert.deepEqual(bucket('5min'), { label: '5 minutes', millis: 300_000 });
  assert.equal(bucket('fortnight'), undefined);
});

test('time labels skip bars on a round stride', () => {
  assert.equal(labelStride(80), 1);
  assert.equal(labelStride(40), 2);
  assert.equal(labelStride(12), 6);
});
