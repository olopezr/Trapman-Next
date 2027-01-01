import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateLabels } from '../src/intel/evaluation.js';

test('AI Lab computes accuracy, macro metrics and confusion matrix', () => {
  const result = evaluateLabels([
    { expected: 'bot', predicted: 'bot' },
    { expected: 'bot', predicted: 'human' },
    { expected: 'human', predicted: 'human' },
    { expected: null, predicted: 'unknown' }
  ]);
  assert.equal(result.sessions, 4);
  assert.equal(result.labelled, 3);
  assert.equal(result.unlabelled, 1);
  assert.equal(result.coverage, 0.75);
  assert.equal(result.accuracy, 2 / 3);
  assert.equal(result.classes.find((x) => x.label === 'bot').precision, 1);
  assert.equal(result.classes.find((x) => x.label === 'bot').recall, 0.5);
  assert.equal(result.confusion.bot.human, 1);
  assert.equal(result.calibration.samples, 0);
  assert.equal(result.calibration.brierScore, null);
});

test('AI Lab reports Brier score and ten-bin expected calibration error', () => {
  const result = evaluateLabels([
    { expected: 'bot', predicted: 'bot', confidence: 0.9 },
    { expected: 'bot', predicted: 'human', confidence: 0.8 },
    { expected: 'human', predicted: 'human', confidence: 0.6 },
    { expected: 'human', predicted: 'human', confidence: 1.0 },
    { expected: 'bot', predicted: 'bot', confidence: 1.2 },
    { expected: 'bot', predicted: 'bot', confidence: -0.1 }
  ]);
  assert.equal(result.calibration.samples, 4);
  assert.equal(result.calibration.bins.length, 10);
  assert.equal(result.calibration.bins[9].count, 1);
  assert.equal(result.calibration.brierScore, (0.1 ** 2 + 0.8 ** 2 + 0.4 ** 2 + 0 ** 2) / 4);
  assert.ok(result.calibration.expectedCalibrationError >= 0);
  assert.ok(result.calibration.expectedCalibrationError <= 1);
});

test('AI Lab handles empty and entirely unlabelled corpora', () => {
  const empty = evaluateLabels([]);
  assert.equal(empty.accuracy, null);
  assert.equal(empty.macroF1, null);
  assert.equal(empty.calibration.expectedCalibrationError, null);
  const unlabelled = evaluateLabels([{ expected: null, predicted: 'unknown', confidence: 0.9 }]);
  assert.equal(unlabelled.labelled, 0);
  assert.equal(unlabelled.coverage, 0);
  assert.equal(unlabelled.confusion.unknown, undefined);
  assert.equal(unlabelled.calibration.samples, 0);
});
