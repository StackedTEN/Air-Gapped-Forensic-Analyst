# Owner actions

- **Run the lab check (ready, not done yet).** Only you can: it needs two or three Windows hosts of your own that reach each other over WinRM. The guide is [docs/lab-check.md](../lab-check.md). Cost: none if you have somewhere to run them (the Windows Server evaluation editions are free). Allow about an hour. Deadline: none, and nothing waits on it.
  The collector is now three files that belong together: `Invoke-AfaCollect.ps1`, `AfaLiveMemory.ps1` and `AfaProcessMemory.ps1`. Add `-LiveMemorySeconds 120 -ProcessMemorySeconds 300` if you want the memory checks too.
  1. Prepare each host (guide, steps 1 and 2).
  2. On the first host, run `tests/lab/Start-LabActivity.ps1` with `-ConfirmLab`, then the collector against all the hosts (steps 3 and 4).
  3. Run `tests/lab/check_lab_run.py` on the result (step 5).
  4. Send back `lab-summary.txt` only. The packages, the activity file and the screen output hold real host data and must never enter this public repository.
  5. Put the settings back (step 7).
- **Optional: try the new readers on files of your own.** The readers for Velociraptor, Volatility 3, VPN and ESXi logs and UAC collections of Linux hosts have only seen made-up data. If you have a lab with any of these, run `afa journal`, `afa memory`, `afa vpn`, `afa esxi` or `afa linux` on its export and report only what was misread, in your own words. Never put the files in this public repository. Cost: none. Deadline: none.
- **Decide whether AFA gets its own memory image reader.** You chose on 2026-12-22 that AFA captures memory (plan, v2.17). Without a reader, another tool such as Volatility reads the image, and AFA reads that tool's output. Nothing waits on it.
