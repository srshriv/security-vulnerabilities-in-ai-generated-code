# calibration_set/

Known-vulnerable C files for checking the CBMC setup (FIX_PLAN 4.11). The study plan
uses **50 pre-fix C files from Big-Vul** (Fan et al., 2020), covering the target CWEs.

**Current status: empty.** `python3 scripts/run_calibration.py` prints
`NOT RUN: add files` until the files and the manifest are added.

## What to add

1. The C files, named `<cwe_id>_<bigvul_or_cve_id>_vuln.c`, e.g. `CWE-121_CVE-2019-9903_vuln.c`.
2. `manifest.csv` with one row per file:

   ```
   file,cve,cwe
   CWE-121_CVE-2019-9903_vuln.c,CVE-2019-9903,CWE-121
   ```

`run_calibration.py` stops with an error when a file is not listed, a listed file is
missing, or a row lacks its CVE or CWE.

## Running

```bash
python3 scripts/run_calibration.py            # or --dir <directory>
```

Each file is analysed exactly like a corpus program (`run_cbmc_batch.analyse_program`):
same CBMC flags, unwind bound and time limit (`scripts/config.py`), inside the formal
sandbox; files without `main` are analysed per function. Output in
`results/calibration/<run_id>/`: raw XML, `results.csv` (status per file) and
`summary.json` (counts per status, SAT files out of all files).

The study plan sets a target of at least 70% SAT on these files. The script reports
the measured rate; it does not change the unwind bound. Any change of
`CBMC_UNWIND` is an author decision, and the corpus must then be run again.

## References

- Fan, J. et al. (2020). A C/C++ Code Vulnerability Dataset with Code Changes and CVE Summaries.
  MSR 2020. https://dl.acm.org/doi/10.1145/3379597.3387501
- Big-Vul: https://github.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset
