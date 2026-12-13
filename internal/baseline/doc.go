// Package baseline implements the three comparison schemes of the evaluation (plan §3,
// docs/baselines.md) on the prototype's shared tools: B-Li (Scheme [1], block-level
// decentralized chameleon hash), B-Liu (Scheme [26], per-transaction threshold chameleon hash
// with an aggregator) and B-Xue (Scheme [32], per-transaction chameleon hash adapted by one
// redactor). Each step names the row of docs/baselines.md it implements; the authors approved
// those models on 2026-12-13.
package baseline
