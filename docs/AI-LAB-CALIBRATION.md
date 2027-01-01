# AI Lab calibration metrics

The labelled-session evaluator emits the `trapman.ai-lab/v3` report schema.

Alongside accuracy, coverage, macro precision/recall/F1, per-class metrics and the confusion
matrix, v3 reports confidence calibration for labelled sessions that contain a valid numeric
confidence in the inclusive range 0–1.

## Metrics

- **Brier score:** mean squared error between the classifier confidence and the binary outcome
  (1 when the predicted class matches the expected label, otherwise 0). Lower is better.
- **Expected calibration error (ECE):** ten equal-width confidence bins; each bin compares mean
  confidence with observed accuracy, weighted by its share of scored sessions. Lower is better.
- **Calibration bins:** lower/upper bounds, sample count, mean confidence and observed accuracy.
  Empty bins have null confidence and accuracy.

Only labelled sessions with finite confidence values in [0, 1] contribute. Invalid or missing
confidence values are excluded from calibration metrics but remain part of the classification
metrics. Unlabelled sessions never contribute to calibration.

## Interpretation and limitations

These are diagnostic measurements on the supplied corpus; they do not calibrate or modify the
classifier. The classifier's confidence remains heuristic. ECE is sensitive to corpus size and
binning, and Brier score evaluates correctness confidence rather than a full multiclass
probability distribution. Report sample counts and inspect the bins before drawing conclusions.
Use a representative, independently labelled holdout corpus for model comparisons; do not tune
and report on the same small sample.

Run the evaluator:

```bash
npm run ai-lab -- data/labelled-events.jsonl
```
