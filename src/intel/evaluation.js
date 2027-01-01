// Deterministic, dependency-free evaluation metrics for labelled visitor sessions.
export function evaluateLabels(rows) {
  const labelled = rows.filter((row) => typeof row.expected === 'string' && row.expected.length > 0);
  const labels = [...new Set(labelled.flatMap((row) => [row.expected, row.predicted]))].sort();
  const confusion = Object.fromEntries(labels.map((expected) => [expected, Object.fromEntries(labels.map((predicted) => [predicted, 0]))]));
  for (const row of labelled) confusion[row.expected][row.predicted]++;

  const classes = labels.map((label) => {
    const tp = confusion[label][label];
    const support = labelled.filter((row) => row.expected === label).length;
    const predicted = labelled.filter((row) => row.predicted === label).length;
    const precision = predicted ? tp / predicted : 0;
    const recall = support ? tp / support : 0;
    return { label, support, predicted, precision, recall, f1: precision + recall ? 2 * precision * recall / (precision + recall) : 0 };
  });
  const correct = labelled.filter((row) => row.expected === row.predicted).length;
  const mean = (key) => classes.length ? classes.reduce((sum, item) => sum + item[key], 0) / classes.length : null;
  const scored = labelled.filter((row) => typeof row.confidence === 'number' && Number.isFinite(row.confidence) && row.confidence >= 0 && row.confidence <= 1);
  const bins = Array.from({ length: 10 }, (_, index) => ({ lower: index / 10, upper: (index + 1) / 10, count: 0, confidence: 0, accuracy: 0 }));
  let brierTotal = 0;
  for (const row of scored) {
    const outcome = row.expected === row.predicted ? 1 : 0;
    const bin = bins[Math.min(9, Math.floor(row.confidence * 10))];
    bin.count++;
    bin.confidence += row.confidence;
    bin.accuracy += outcome;
    brierTotal += (row.confidence - outcome) ** 2;
  }
  let ece = 0;
  for (const bin of bins) {
    if (bin.count) {
      bin.confidence /= bin.count;
      bin.accuracy /= bin.count;
      ece += (bin.count / scored.length) * Math.abs(bin.accuracy - bin.confidence);
    } else {
      bin.confidence = null;
      bin.accuracy = null;
    }
  }
  return {
    sessions: rows.length, labelled: labelled.length, unlabelled: rows.length - labelled.length,
    coverage: rows.length ? labelled.length / rows.length : null,
    accuracy: labelled.length ? correct / labelled.length : null,
    macroPrecision: mean('precision'), macroRecall: mean('recall'), macroF1: mean('f1'),
    calibration: {
      samples: scored.length,
      brierScore: scored.length ? brierTotal / scored.length : null,
      expectedCalibrationError: scored.length ? ece : null,
      bins
    },
    classes, confusion
  };
}
