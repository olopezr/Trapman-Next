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
});

test('AI Lab handles empty and entirely unlabelled corpora', () => {
  const empty = evaluateLabels([]);
  assert.equal(empty.accuracy, null);
  assert.equal(empty.macroF1, null);
  const unlabelled = evaluateLabels([{ expected: null, predicted: 'unknown' }]);
  assert.equal(unlabelled.labelled, 0);
  assert.equal(unlabelled.coverage, 0);
  assert.equal(unlabelled.confusion.unknown, undefined);
});
