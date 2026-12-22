# Owner actions

- **Should the collector read LSASS's code pages? Your two instructions disagree.** The plan (v2.13, item 3, your decision of 2026-12-22) says yes, code pages and headers only. The scheduled task's own instructions, rule 7, say the collector never reads LSASS memory. The build followed the stricter one: everything else in v2.13 is done, and LSASS is not read. What that leaves open: code injected into LSASS itself does not show, except through Sysmon and open handles. Cost: none. Deadline: none, nothing waits on it.
  - To allow it: open the scheduled task, and change rule 7 from "never reads LSASS memory" to "reads only code pages and module headers of LSASS, never its data". The next run builds it.
  - To keep it as it is: tell the build so in the plan, and item 3 is dropped.
- **Run the lab check (ready, not done yet).** Only you can: it needs two or three Windows hosts of your own that reach each other over WinRM. The guide is [docs/lab-check.md](../lab-check.md). Cost: none if you have somewhere to run them (the Windows Server evaluation editions are free). Allow about an hour. Deadline: none, and nothing waits on it.
  The collector is now three files that belong together: `Invoke-AfaCollect.ps1`, `AfaLiveMemory.ps1` and `AfaProcessMemory.ps1`. Add `-LiveMemorySeconds 120 -ProcessMemorySeconds 300` if you want the memory checks too.
  1. Prepare each host (guide, steps 1 and 2).
  2. On the first host, run `tests/lab/Start-LabActivity.ps1` with `-ConfirmLab`, then the collector against all the hosts (steps 3 and 4).
  3. Run `tests/lab/check_lab_run.py` on the result (step 5).
  4. Send back `lab-summary.txt` only. The packages, the activity file and the screen output hold real host data and must never enter this public repository.
  5. Put the settings back (step 7).
- **Optional: try the new readers on files of your own.** The readers for Velociraptor, Volatility 3, VPN and ESXi logs and UAC collections of Linux hosts have only seen made-up data. If you have a lab with any of these, run `afa journal`, `afa memory`, `afa vpn`, `afa esxi` or `afa linux` on its export and report only what was misread, in your own words. Never put the files in this public repository. Cost: none. Deadline: none.
- **Decide on full RAM acquisition** (an image of all of a host's memory, which needs a driver). Not needed by any planned release: v2.13 reads single processes instead. Until decided, AFA only reads the output of an existing Volatility run.
