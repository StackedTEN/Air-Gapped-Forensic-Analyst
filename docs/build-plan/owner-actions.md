# Owner actions

- **Let the scheduled runs reach the public demo.** Until then somebody has to rebuild the demo by hand after each release. The demo was rebuilt by hand on 2026-12-26 from v3.8, so nothing is missing in it now. The next change to a page makes it older again. A run cannot add a repository to itself. Cost: none. Five minutes. Deadline: none; nothing else waits on it.
  1. Open a new chat with Claude Code at claude.ai and ask it to add both repositories: `StackedTEN/Air-Gapped-Forensic-Analyst` and `StackedTEN/Air-Gapped-Forensic-Analyst-Demo`.
  2. Ask it, in that chat, to replace this scheduled task with a new one that has the same instructions. Then delete the old one.
  3. The words of the refusal on 2026-12-24: "GitHub access to this repository is not enabled for this session. [...] This is a run of a scheduled task, and a run cannot add repositories, so do not retry this request. [...] The user can fix that in a new chat on claude.ai, by asking Claude there to add every repository that the task needs, not only the missing one, and then to replace this scheduled task with a new one created in that chat."
- **Try AFA once on your own Windows computer, as if for a customer.** Cost: none. About half an hour. Deadline: before the first real customer. It tests the start file, the engagement steps and the Word files in one go. GitHub's Windows machine starts the file on every change, and the steps were clicked through on Linux, but nobody has done it on a real Windows desktop or opened the files in Word.
  1. Double-click `Start-AFA.cmd`. The page opens in your browser. Choose "Look at the sample case".
  2. "Add evidence": give a case number, choose a folder outside this repository, and press "Begin the engagement".
  3. "Scoping questionnaire": answer "What must never be touched", give your name, and press "Save the answers".
  4. "Initial response plan": press "Write the plan and the requests".
  5. "Reports and exports": press "Write it" beside "Readout" and "Incident report". Open `readout.docx` and `report.docx` from the folder in Word.
  6. "Customer deliverables": read the pages as if you had to send them today. They speak in your name.
  7. Report what was unclear, looked wrong or did not open.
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
- **Optional: try the new readers on files of your own.** The readers for Velociraptor, Volatility 3, VPN and ESXi logs, vCenter Server and UAC collections of Linux hosts have only seen made-up data. The DHCP reader has never seen a real lease. If you have a lab with any of these, run `afa journal`, `afa memory`, `afa vpn`, `afa esxi`, `afa vcenter`, `afa linux` or `afa targets` on its export and report only what was misread, in your own words. Never put the files in this public repository. Cost: none. Deadline: none.
- **Decide whether AFA gets its own memory image reader.** You chose on 2026-12-22 that AFA captures memory (plan, v2.17). Without a reader, another tool such as Volatility reads the image, and AFA reads that tool's output. Nothing waits on it.
- **Try the USB drive on a Mac of your own (ready now, new in v3.7).** Cost: none. About 15 minutes, with the step below. Deadline: before you take a drive to a customer.
  1. Format a USB drive as exFAT. In AFA, open the engagement, then "USB collection kit", choose the drive, and press "Write the drive".
  2. On the Mac, open the folder `AFA-<case number>` on it and double-click `Collect-this-Mac.command`. Note what macOS asks, word for word, and whether it opens the file at all.
  3. Bring the drive back and press "Take" on the same page. The Mac has to stand in the case.
  4. Say what was wrong or unclear. Never put the collected file into this public repository.
- **One run on a Mac of your own (ready now).** Only GitHub's Macs were collected so far. Cost: none. About 20 minutes, most of it waiting. Deadline: before you use it with a customer.
  1. On the Mac: System Settings > General > Sharing > the info button beside Remote Login. Switch it on for your account only. Leave "Allow full disk access for remote users" off the first time, to see what AFA says about it.
  2. Start AFA, open the page "Collect Linux, macOS and VMware", and write `yourname@the-mac` into the field "Macs". Tick "Nothing is left out", give your name, and press "Collect them". Type the passwords in the window that opens.
  3. Look at what stands out. On an ordinary Mac that should be little: programs of Homebrew that start by themselves, for example.
  4. Switch Remote Login off again.
  5. Say what was wrong, missing or odd. Never put the collected file into this public repository.
- **One run each on a real Linux server, a real ESXi host and a real vCenter Server of your own (ready now).** ESXi has only met a stand-in, vCenter only a simulator, and Linux only containers and GitHub's machines. Cost: none if you have a lab. About 20 minutes. Deadline: before you use either with a customer.
  1. Double-click `Start-AFA.cmd` and open the page "Collect Linux, macOS and VMware".
  2. Write one server into each field, for example `admin@web-01`, `esx-01` and `reader@vsphere.local@vc-01`. For vCenter an account with the role "Read-only" on the whole server is enough. For ESXi, switch SSH on first in the host client: right-click Host > Services > Enable Secure Shell (SSH).
  3. Tick "Nothing is left out", give your name, and press "Collect them". Type the passwords in the window that opens, never in the browser.
  4. Look at the case that opens. For ESXi, compare the programs, virtual machines and packages with the host client. For vCenter, look whether the events have their texts, and compare the administrators with Administration > Global Permissions in the vSphere Client.
  5. Switch SSH off again on the ESXi host.
  6. Say what was wrong, missing or odd. Never put the collected files into this public repository.
