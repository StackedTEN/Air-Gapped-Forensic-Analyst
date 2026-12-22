# Owner actions

- **Run the lab check (ready, not done yet).** Only you can: it needs two or three Windows hosts of your own that reach each other over WinRM. The guide is [docs/lab-check.md](../lab-check.md). Cost: none if you have somewhere to run them (the Windows Server evaluation editions are free). Allow about an hour. Deadline: none, and nothing waits on it.
  1. Prepare each host (guide, steps 1 and 2).
  2. On the first host, run `tests/lab/Start-LabActivity.ps1` with `-ConfirmLab`, then the collector against all the hosts (steps 3 and 4).
  3. Run `tests/lab/check_lab_run.py` on the result (step 5).
  4. Send back `lab-summary.txt` only. The packages, the activity file and the screen output hold real host data and must never enter this public repository.
  5. Put the settings back (step 7).
- **Decide on RAM acquisition.** Not needed by any planned release. Until decided, AFA only reads the output of an existing Volatility run.
