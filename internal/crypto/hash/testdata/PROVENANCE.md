# Test-vector provenance

Source: NIST ACVP-Server, `gen-val/json-files/<set>/internalProjection.json`
Repository: https://github.com/usnistgov/ACVP-Server, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
Downloaded: 2026-12-11

SHA-256 of the downloaded files:
```
d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c  ML-DSA-keyGen-FIPS204.json
ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6  ML-DSA-sigGen-FIPS204.json
4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a  ML-DSA-sigVer-FIPS204.json
dba4689436c7e440e61dc517210def3e8e09e50c0e9eff29ea66d89bdd0f2c63  SHA3-256-2.0.json
94d0992ed2acbebe45f359cb1ffaceaf881a170339935ba9d2d36c8388005d26  SHAKE-256-1.0.json
```

Subsets kept (unchanged values, fewer fields):
- `mldsa65_acvp.json.gz`: ML-DSA-65 only — all keyGen tests (25); sigVer with
  signatureInterface=external, preHash=pure (15); deterministic sigGen with
  signatureInterface=external, preHash=pure (15).
- `sha3_acvp.json.gz`: SHA3-256 AFT tests with byte-aligned messages (151); SHAKE-256 AFT and
  VOT tests with byte-aligned messages and output lengths (210).
