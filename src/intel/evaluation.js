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
  return {
    sessions: rows.length,
    labelled: labelled.length,
    unlabelled: rows.length - labelled.length,
    coverage: rows.length ? labelled.length / rows.length : null,
    accuracy: labelled.length ? correct / labelled.length : null,
    macroPrecision: mean('precision'),
    macroRecall: mean('recall'),
    macroF1: mean('f1'),
    classes,
    confusion
  };
}
