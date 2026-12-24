# Owner actions

- **Let the scheduled task reach the public demo.** `StackedTEN/Air-Gapped-Forensic-Analyst-Demo` was not given to this scheduled session, so the demo still shows the console from before v3.2. Cost: none. About five minutes. Deadline: none, but until then the demo looks older than the tool.
  1. Open a new chat on claude.ai and ask Claude to add both repositories, `StackedTEN/air-gapped-forensic-analyst` and `StackedTEN/Air-Gapped-Forensic-Analyst-Demo`. A running scheduled session cannot add one itself.
  2. In that chat, ask Claude to replace this scheduled task with a new one that has both.
- **Try the start file once on your own Windows computer.** Cost: none. Ten minutes. Deadline: none. Double-click `Start-AFA.cmd`, open the sample case, and begin an engagement in a folder outside this repository. GitHub's Windows machine starts the file on every change, but nobody has clicked through it on a real desktop. Report what was unclear.
- **Run the lab check (ready, not done yet).** Only you can: it needs two or three Windows hosts of your own that reach each other over WinRM. The guide is [docs/lab-check.md](../lab-check.md). Cost: none if you have somewhere to run them (the Windows Server evaluation editions are free). Allow about an hour. Deadline: none, and nothing waits on it.
  The collector is now a folder of files that belong together: copy all of `collector/`. Add `-LiveMemorySeconds 120 -ProcessMemorySeconds 300` if you want the memory checks too.
  1. Prepare each host (guide, steps 1 and 2).
  2. On the first host, run `tests/lab/Start-LabActivity.ps1` with `-ConfirmLab`, then the collector against all the hosts (steps 3 and 4).
  3. Run `tests/lab/check_lab_run.py` on the result (step 5).
  4. Send back `lab-summary.txt` only. The packages, the activity file and the screen output hold real host data and must never enter this public repository.
  5. Put the settings back (step 7).
- **Optional, in the same lab: the sweep and the capture tool.** Neither has met real lab hosts yet. Cost: none. Allow about an hour. Deadline: none, and nothing waits on it.
  1. The sweep: `collector\Invoke-AfaSweep.ps1 -Packages .\lab-packages -Scope <host 2>,<host 3> -ConfirmEachRound -Credential (Get-Credential)`, starting from a package of the first host. With a lab domain, try `-Domain <name>` too: reading Active Directory has never been tested on a real one. Report whether the lists in `round-01` make sense and what stopped the run.
  2. The capture tool: only if you want to use one. Take a tool you trust to a lab machine with nothing on it, and use the second command in the [field guide](../field-guides/v2.17.md) with its hash. A wrong driver can crash the machine. Never put the image in this repository.
- **Try the engagement commands once, before you use them with a customer.** Cost: none. Allow about half an hour. Deadline: before the first real case.
  1. Run the commands at the top of the [field guide](../field-guides/v3.1.md) with the sample case, in a folder outside this repository.
  2. Open `readout.docx` and `report.docx` in Word. This project could only open them in LibreOffice.
  3. Read the nine pages in `afa/runbooks` as if you had to send them to a customer today. They speak in your name. Change what does not fit how you work.
- **Optional: try the new readers on files of your own.** The readers for Velociraptor, Volatility 3, VPN and ESXi logs, vCenter Server and UAC collections of Linux hosts have only seen made-up data. The DHCP reader has never seen a real lease. If you have a lab with any of these, run `afa journal`, `afa memory`, `afa vpn`, `afa esxi`, `afa vcenter`, `afa linux` or `afa targets` on its export and report only what was misread, in your own words. Never put the files in this public repository. Cost: none. Deadline: none.
- **Decide whether AFA gets its own memory image reader.** You chose on 2026-12-22 that AFA captures memory (plan, v2.17). Without a reader, another tool such as Volatility reads the image, and AFA reads that tool's output. Nothing waits on it.
- **Later, when v3.4 and v3.5 are built: one run each on a real Linux server and a real ESXi host of your own.** The Linux collector is tested on GitHub's machines, but ESXi has only a stand-in. Cost: none if you have a lab. Deadline: before you use either with a customer. The steps will be here when the releases are merged.
