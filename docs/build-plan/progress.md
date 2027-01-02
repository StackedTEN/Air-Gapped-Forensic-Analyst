PHASE COMPLETE

Every release of the plan is built, v2.9 to v3.8. What is left needs the owner: see `owner-actions.md`. The public demo was rebuilt by hand from v3.8 on 2026-12-26.

# Progress

Newest entry first.

## 2027-01-01: the authorized scope, the intake questionnaire, and how far back the logs are read

Two questions of the owner while going through the console. "How do we know the scope initially?" The console used "scope" for what may be contacted and left the reader to think of the scope of compromise. And "what is wrong with: On which day was it noticed? It sets how far back the logs are read". That day is when the defenders caught up, not when the intrusion began.

- **"Authorized scope" everywhere a reader sees it**: the launch forms, the run page, Investigation status, the loop's own reasons and the refusals. The page is the **Intake questionnaire**, with the sections "Required before collection" and "Environment and incident details". The field is "Lookback period (days)".
- **The question says what its answer is**: the latest date the intrusion could have begun.
- **The launch pages start from the engagement's lookback period**: to the day it was noticed and 30 days before it. Before, the page always offered 30 days and the engagement's answer reached only the plan.
- **The first host of an investigation is read 365 days back**, or as far as its logs go (`-FirstDays`).
- **Patient zero and a domain controller are collected once more** when fewer than 30 days of complete records lie before the first record of the attack there: 365 days back, and up to five times while each collection brings a package.
- **The case says when the first record on patient zero may not be the beginning**: on the Case overview under Coverage gaps and caveats, in the report, and as "unsure" on Investigation status, with the number of days and what would settle it. In the sample case web-01 is now the first host of an investigation, read 365 days back: its own log holds 14 days before the attack, and the case says so. Its domain controller was read seven days back and is collected once more.
- **Tests:** 3317 pass and 21 are skipped on Linux with PowerShell and Playwright. The stand-in for the collector brings a second, deeper package when a host is collected once more.

Not done: a domain controller is read further back on its second collection, not its first, because the loop does not know what a host is before it has a package of it. The USB collection kit still uses the plan's days for every host.

## 2026-12-31: the labels inside the pages

The owner asked what "Whole window" on the Collection coverage page means. It meant that every event of that ID was collected for the whole lookback period. Nobody outside could know. The pass before had changed the menu, the titles and the section heads, and had not read the chips, column heads and state words inside each page.

- **Every page was read for such labels** (712 of them on 148 pages of the demo case), and about ninety were replaced. Collection coverage says complete or truncated, lookback period, events kept / found, and collected, access denied, disabled or not present for an artifact source. IOC triage results says IOC match, no IOC match and unreachable. Investigation status says undetermined. The hunt says no anomalies, insufficient data and not applicable. A review is a true positive, a false positive or needs investigation, in the register and the report too. An evidence request is requested, partially received, received, not available or withdrawn. The forms say starting host, scope, exclusions, analyst and case ID, and advanced options.
- **A test reads every page for the old labels**, so that none comes back.
- **Tests:** 3297 pass and 21 are skipped on Linux with PowerShell and Playwright.

Not done: the HTML reports keep some of their own headings, a Linux, Mac or ESXi server's pages were only touched where a label was shared, and the customer's pages keep everyday words.

## 2026-12-31: the console's menu and its words (first of three passes on the interface)

A review of the console measured what makes it hard to follow (the owner has it, with mockups). This is its first pass. The colours did not change.

- **The menu fits on a laptop.** It had 33 entries in a case, and 15 of them were below the edge of a 1380 by 900 screen. Now its groups fold, only Case and Hosts are open at first, what a reader folds stays folded, and the whole menu is in view at 1366 by 768. On a host, the artifact tables are one folded group.
- **More hosts do not make it longer.** Above six hosts the menu shows the first six in triage order, a search box for name or address, and one button for all. Tried with made-up cases of 18, 60 and 250 hosts.
- **The words are those of incident response**, on the pages, in the report, on the command line and in the answers: host, patient zero, compromised, IOC sweep, IOC blocklist, hold for review, response actions, clock skew, limitations. Every response step names its phase (containment, notification, eradication, evidence preservation, recovery) and says isolate, block, disable, reset, revoke or reimage. The order by timing is as it was.
- **A page is called what its menu entry is called.** 24 pages had another title than their entry. A test opens every page and compares.
- **Keyboard and contrast.** The first key reaches "Skip to page" (it took 35 presses to get past the menu), the open entry is marked for a screen reader, and the small grey text that measured 4.0 to 4.4 to 1 now measures 5.6 to 1 or more.
- **Tests:** 3295 pass and 21 are skipped on Linux with PowerShell and Playwright. `tests/test_console_menu.py` is new, with 18 of them.

Not in this pass, and next: the Overview, Findings and Timeline pages themselves (their order, filters, readable dates, a table of hosts in place of cards), then the forms that start a run, the empty pages and the text sizes. The menu shows no counts of what is left to review yet. The pages of a Linux, Mac or ESXi server keep their entries. The customer's pages (`afa/runbooks`) and the README's own prose still say "machine".

## 2026-12-26: v3.8 checked, and the public demo brought up to it

- **The whole suite ran on another machine.** One test failed there, and it was right: the exclusion check of the USB drive on Linux used an exponent in `awk`. A small BusyBox (Ubuntu's `busybox-static`, for example) is built without that, so the check stopped and nothing was collected. It works without one now, and a test keeps it so.
- **The public demo shows v3.7 and v3.8.** Its investigation has a Linux server, a Mac and an ESXi host in it, its hunt goes over eight Windows servers, eight Linux servers and six Macs, and its Mac has downloads, permissions and a profile. The scheduled runs still cannot reach it, see `owner-actions.md`.

## 2026-12-25: hunting on Macs and Linux servers (v3.8)

- **The hunt compares them too**, each with its own kind: Macs with Macs, a Linux server with its own family of distributions. On the pages "Hunt without intel" and "Rare items", in the reports, and as `afa hunt --linux` and `afa stack --linux`.
- **What stands out:** start entries, programs, ports, keys, accounts, administrators, packages, signers, profiles and commands that only one or two have; a login at a new hour; one account on many machines; rejected logins from inside; names that look random; a machine unlike the others.
- **"Hunt the enterprise" takes them** beside Windows machines, collects them first over SSH, and goes on from their strong leads inside the scope.
- **Seven of the fourteen tests are listed as not possible** on these systems, with what is missing. They keep no history of their connections.
- **A fresh review found 11 points, all fixed.** Three mattered most: a machine that was collected twice hid an attacker's items, a cut or linked file of keys still counted as whole, and one busy server pushed another one's new key off the list.

- **GitHub's Windows machine found two more:** Git had changed the line ends of the new samples there, and reading the engagement's answers in the very moment they are saved could be refused. Both are fixed.

Known limits:

- Five machines of one kind are needed. On Red Hat and its rebuilds the installed packages are not known.
- The hunt has met made-up fleets, GitHub's machines and containers. No customer's fleet of servers or Macs was compared yet.
- **The public demo was not rebuilt**, although pages changed: this session cannot reach that repository. See `owner-actions.md`.

## 2026-12-25: Macs, all the way (v3.7)

- **The USB drive collects from Macs and Linux servers too.** One drive, a file to start for each system, the same check of what must never be touched. GitHub's Macs opened the file from a disk image, once excluded and once not. Five Linux distributions ran it.
- **A trail goes on to a Mac.** A Mac among the Linux servers, or the other way round, is recognized by its first answer and collected once more with the right script.
- **More of a Mac:** configuration profiles without their settings, the mark of a download with its time and program, and commands that matter there. The list of downloads and the permissions come only with a tick each. GitHub's Macs gave a real list of permissions, and it was read.
- **Two fresh reviews and the real Macs found 20 points, all fixed.** Three mattered most: the drive's script did not start in macOS's old shell, a dot in a Mac's name let an excluded Mac pass, and one made-up list could have filled the analyst's memory.

Known limits:

- **No customer's Mac was collected yet**, and no real list of downloads was read. A real installed profile was not seen either: GitHub's Macs have none.
- An alias, or a machine that was moved to another network, the drive cannot know.

## 2026-12-25, asked by the owner: what Macs still lack

- **The plan goes on.** v3.7 (Macs, all the way) and v3.8 (hunting on Macs and Linux servers) are new and open. Begin with v3.7, item 1: the USB drive for Macs, because Remote Login is off on most of them.
- **Checked by a second pair of eyes:** the collector for Macs of v3.6. Both jobs on GitHub's Macs passed on its last commit, clean and with things planted. The run on `main` after the merge ended red because GitHub had no Mac free ("The job was not acquired by Runner"). Started again, the check itself was wrong: macOS's print service had written its own certificate into `/etc/cups/certs` in the meantime, and that counted as a change by the script. The check leaves that one folder out now.
- **What the README did not say and does now:** the hunt compares Windows machines only, the USB drive is for Windows only, and no customer's Mac was collected yet.
- **The public demo** was rebuilt by hand from this state, with a Mac and a vCenter Server in it.

## 2026-12-25: macOS (v3.6), the last release of the plan

- **A collector for Macs.** One script that only reads, over SSH or on the Mac itself: programs with their real file and signer, connections, start entries, login items, accounts, keys, histories, and the logins and sudo commands of the unified log.
- **On the page "Linux, Macs and VMware"**, in Investigate, and as `afa collect-macos`. A Mac opens as a case alone or beside the others, with its own pages.
- **What stands out:** programs from odd folders, programs whose file is gone, start entries that call themselves Apple's, programs that no developer signed, hidden accounts, protection that is switched off, and the commands and logins known from Linux.
- **Two pages for the customer's staff**, on Macs and on storage systems, and two more questions for the first call.
- **Two fresh reviews found 25 points, all fixed or stated.** Three mattered most: a file above 786 KB would have made the whole collection unusable, one account could have filled it, and a certificate with Apple's name written into it would have passed for Apple's.
- **Tests:** 3117, with PowerShell and Chromium. GitHub's Macs (macOS 15 and 26) run the script on every change, clean and with harmless things planted, and start a run from the page with a Mac as the workstation.

Known limits:

- **No customer's Mac was collected yet.** GitHub's Macs have System Integrity Protection off and give the login more access than most Macs do.
- No screen sharing login was seen for real, only its documented form.
- The list of downloads and the privacy permissions are not read, and Apple's own start entries are left out.
- Logs of storage systems and traffic logs of firewalls are kept with their hash and not read by AFA.
- **The public demo was not rebuilt**, although pages changed: this session cannot reach that repository. See `owner-actions.md`.

## 2026-12-25: the rest for Linux, and vCenter (v3.4 and v3.5)

- **Memory checks for Linux** (off unless asked for): code that runs without a file, and code that was changed after it was loaded. Nothing is attached to or stopped. Programs that compile code by themselves are named as "not judged".
- **More of a Linux host is read:** the audit log, the messages log, who is logged in, containers by name, and, when asked for, programs that differ from their package.
- **A memory image of a Linux host** by a tool that the operator brings, checked by its hash, on the host itself.
- **A Linux server's clock is measured** and taken out of its times once.
- **Logins that both ends recorded** are held against each other: both ends, named, or one end. They stand beside the attack path.
- **From a Windows machine to a Linux server:** `ssh`, PuTTY, WinSCP and port 22 name servers for a list of their own, which goes to the page for servers with one press.
- **vCenter Server through its own interface:** a fixed list of reading calls, a certificate that a person confirms once, a password that is typed in the window and kept nowhere. On the page, in Investigate, and as `afa collect-vcenter`.
- **Each Linux server and ESXi host has a menu of its own**, with seven pages, like a Windows host.
- **A machine's memory** from a snapshot is recorded by path, size and hash, marked as sensitive, and never read. vSAN's pointer files are refused.
- **A page for the customer:** open SSH on an ESXi host for one hour, and close it again.
- **Fresh reviews before each merge found 106 points.** Three would have mattered most: a file name on a host could forge a login in the stream, a vCenter server's error text could have carried the password into a log, and a real vCenter would have sent its events without their texts, which the simulator does not show.
- **Tests:** 3022, with PowerShell and Chromium. The workflow runs the memory checks on three of GitHub's Linux machines, which have to stay quiet, and the vCenter collection against `vcsim`.

Known limits:

- **vCenter has met a made-up server and a simulator, ESXi a stand-in.** Neither has met a real one.
- Global permissions of vCenter may be missing in the list of roles, and its appliance's sign-in log has to be brought as a file.
- The memory checks see nothing in a program that a rootkit hides, and do not judge Java, .NET, browsers and other programs that compile code.
- The check of packages does not run on Red Hat and its rebuilds: asking `rpm` there writes into its folder.
- **The public demo was not rebuilt**, although pages changed: this session cannot reach that repository. See `owner-actions.md`.

## 2026-12-24, asked by the owner: Linux and ESXi servers from the console (v3.4 and v3.5)

- **A page for them.** "Linux and ESXi servers" takes a list, asks nothing in the browser that is a secret, and collects one server after the other in a window where `ssh` and `sudo` ask. What must never be touched is checked by name and address before each one.
- **It follows the trail.** From accounts that did something telling, AFA goes on to the servers they went to, inside a scope, until nothing new comes.
- **Inside Investigate too.** Servers are collected first. What stands out on them is looked for on every Windows machine, and the other way round, in every round. An investigation can begin with them.
- **ESXi has its own collector**, one readable script over SSH that only shows things. What stands out: programs from a datastore, machines that are not registered, packages without a valid signature, keys, start files.
- **A case of servers alone opens**, with its timeline, its register and its reports. Before this, a case needed a Windows package.
- **Tried for real** on Debian 12, Ubuntu 24.04, Rocky Linux 9, openSUSE Leap 15.6 and Amazon Linux 2023, as containers: one name typed, and the trail led through all five. Amazon Linux's small image has no `find`, and the script had read almost nothing there. It now goes through the folders itself.
- **Red Hat's log gives no year and no zone.** AFA takes the year from the day of its own collection, and finds the zone's name by its rules when `/etc/localtime` is only a copy.

- **Fixed on the way:** the engagement's answers were written while another part of the console could be reading them, which ended one in twenty test runs with half a file. They are written whole now.
- **Tests:** 2701, with PowerShell and Chromium. GitHub's Linux machine presses the button against the five distributions, and its Windows machine does it with Windows' own `ssh`.

Known limits:

- **ESXi has not met a real host.** The stand-in is the same shell with commands that answer in the form of the real ones.
- In a container the kernel's modules and other accounts' programs are not shown. A full Red Hat, SUSE or Amazon server has not been tried.
- A server's clock is not measured, and a login that both ends recorded is not joined yet.
- From a Mac the page has not been tried.

## 2026-12-24: our own collector for Linux (v3.4, item 1)

- **One shell script, nothing to install.** `collector/afa-collect-linux.sh` reads what a restart erases first, then logs, journal, start entries, accounts, keys and histories. It writes one stream and nothing on the host. UAC archives are still read.
- **The running host is read back** in the case, the page "Linux hosts" and `afa linux`: programs from memory or from odd folders, libraries forced into a program, connections with their process, two lists of modules, programs with their owner's rights. Leads only.
- **A login counts once** when the journal and `auth.log` both hold it. One that is missing in `auth.log` is a lead.
- **Three rounds of review found 26 points, all fixed or stated**, three of them serious: an account on the host could have made root read `/etc/shadow` into the file, a program could have rewritten its own record, and packed older logs stopped the reader.
- **Tests:** 2592, with PowerShell and Chromium. GitHub's Linux machines (Ubuntu 22.04, 24.04 and ARM) run the script for real on every change.

Known limits:

- Not run yet on Red Hat, SUSE, Amazon Linux or a real server. bash, dash and busybox were tested.
- Not collected yet: `audit.log`, `/var/log/messages`, who is logged in, containers by name, changed files of packages, and the memory checks.
- **`afa collect-linux admin@web-01 --out web-01.afa`** runs it over SSH from a Linux workstation, with one connection and no file written on the host. A review of it found 13 points, among them a typed password that would have landed in the file; all fixed or stated. Not tried from Windows or macOS yet. The console has no button for it yet.

## 2026-12-24: v3.3 is complete (items 4 to 6)

- **Two collections of one host are one host.** Records count once, changes are shown for each time, and every row names its collection and package. Each package keeps its own check. The button beside a new memory collection puts it into the case.
- **Further back by itself.** A compromised machine whose logs were read only from after the attack there is collected once more, further back, inside the same fence. It stops asking when the machine's own log begins later.
- **Collect machines.** A page for a list of machines without the loop: typed, from a file, from Hosts to collect, or the whole scope.
- **Fixed on the way:** a sign-off never covered the files behind the case. "Is it complete?" said yes when a key log had been refused, and said "the log holds no more" when only too few days had been asked for. A host's coverage was compared on the wrong clock. An address that two hosts had tied a logon to whichever came last.
- **Tests:** 2516, with PowerShell and Chromium. The Windows workflow now reads two real collections of its machine as one host.

Known limits:

- Still not proven on several real machines or in a real domain. That is the owner's lab check.
- The public demo does not show these pages: its repository was not given to this session (`owner-actions.md`).
- The same memory finding in two collections is one item only when its text is the same. A program that was started again shows twice, once for each collection.
- When the packages of a name do not both name a domain, only the name says that they are one machine. The case says so.

## 2026-12-24: AFA investigates and hunts on its own (v3.3, items 1 to 3)

- **Investigate.** One machine, a scope, what must never be touched, one press. The loop collects, analyzes, pivots and goes round again without a question, then makes one case with a register and writes the report. It can begin with this computer, the open case or indicators, too.
- **Is it complete?** Eight fixed questions with their reasons. Also `afa complete`.
- **Hunt the enterprise.** A light collection of the whole scope, compared, and the strong leads followed by an investigation if that was chosen.
- **The statistics of the hunt.** Eight new measures beside those of v2.18, and a list of every test with what it came to. The clustering of v2.18 had only grouped commands that were the same after leveling.
- **The collector** (2.18.0) can leave the event log files on a host (`-NoEventLogFiles`), so that a wide collection stays small and still brings SRUM.
- **Not proven yet:** several real machines, and a real domain. The Windows workflow runs the page over WinRM against the runner itself under a second name.

## 2026-12-24, asked by the owner: "How do I hunt?"

- **The Hunt page did not say how to hunt, and ended in "Nothing could be judged".** It now opens with six steps. If there is too little to compare, it says so and has buttons for what to do next.
- **A lead leads on.** "Look for it on every machine" opens the sweep with the lead's address, account or program and searches at once.
- **Tests:** 2362, with PowerShell and Chromium.

## 2026-12-24, found by the owner: reports that could not be read

- **Seven of the nine web reports squeezed text into a column one letter wide** wherever a long record stood beside it, and the campaign report's list of hosts did it too. The record stands under the text now. The campaign report also had no style at all for some of its rows.
- **Why no test saw it:** the tests read the words in the files and never looked at the page. A new test measures every report in a browser, on a laptop and a phone.
- **Also:** reports no longer say that an AI answered when the fixed rules did, and Sysmon findings have their names in words. The PDF files were looked at page by page and were fine.
- **Tests:** 2359, with PowerShell and Chromium.

## 2026-12-24, the public demo

- **The demo shows v3.2** with the engagement pages, the reports and a simulated collection. It was built from `ea036ca`, and its own check passed (121 pages).
- **For the next runs:** the scheduled task's instructions name `StackedTEN/Air-Gapped-Forensic-Analyst-Demo` since today. Add it with `add_repo`, as this repository is added, and rebuild it after a change to a page. If it is refused, write the exact words of the refusal into `owner-actions.md`.

## 2026-12-24: v3.3, item 6, a USB drive for hosts without a way in

- **An engagement has a page "Collect with a USB drive".** It writes one folder: the collector, the choices, and one file to double-click on each computer. What the customer excluded travels along, and the computer's own name and addresses are held against it before anything is read.
- **What comes back is taken from the same page**: copied beside the engagement, hashed again there, recorded, and added to the case. So a new case gets its first host without a command line.
- **On Windows** the live check writes a drive, starts its file, takes the package, and tries an excluded computer.
- **Tests:** 2354, with PowerShell and Chromium. Two fresh reviews found 16 points: an excluded computer that was cut off or runs a Turkish Windows would have been collected, and one unreadable package held back all others. All are fixed or their limit is stated.

Known limits:

- Windows' question for administrator rights was not seen: GitHub's machine has them already. The line behind it was run there without the question.
- An alias on the list, or an excluded computer that was moved to another network, cannot be known on the computer. The page and the drive say so.
- The drive takes no memory image and has no Stop: closing its window ends it. A run that was cut off is shown as "not finished" and never added.
- The drive has to come back under the same drive letter. Otherwise its packages are added on the page "Add evidence".

## 2026-12-24: v3.2, the console runs the whole tool

- **No command line is needed any more.** A double click starts AFA and opens a start page. From there a case is opened or begun, evidence is added, the customer's questions are answered, findings are reviewed and signed off, and every report is written. A browser test does a whole case that way with the mouse.
- **What arrives is hashed first**, then checked, then the case is read again with it. What cannot be used stays in the register and changes nothing.
- **The page and the command write the same files.** One module makes them for both, and a test compares them.
- **The collection button** takes several hosts, the days, budgets and lists you choose, and a memory image of this computer. Stop ends the work and takes the collector's folder off the hosts first.
- **"What runs" and "who answers" have their place.** A model can be chosen only when it runs on this computer.
- **The sample case** shows how LSASS was protected, the search for dumps and the change journal, so the Memory page no longer reads as if half of it were missing.
- **Fixed on the way:** a folder with any program's own `manifest.json` counted as a verified package. A web page that pointed its name at this computer could read an open case. A local model's questions followed the computer's proxy settings. All three are closed.
- **Tests:** 2303, with PowerShell and Chromium. Four fresh reviews found more than 40 points, a dozen of them serious. All are fixed, or their limit is stated.

Known limits:

- Nobody has clicked through the start file on a real Windows desktop yet. GitHub's Windows machine starts it on every change.
- The memory image button was tried with a stand-in for the collector only. The collector's own capture is tested on Windows.
- A host report or brief that a model writes is only on the command line.
- The public demo still shows the console from before v3.2: its repository was not given to this session.

## 2026-12-23, asked for by the owner: the plan goes on

- **New in the plan:** v3.2 (the console runs the whole tool), v3.3 (any Windows host, several at once, and a second collection joins the case), v3.4 (Linux), v3.5 (ESXi and vCenter), v3.6 (macOS, and what comes from devices).
- **The public demo** now plays a full simulated collection and has its own check. The plan says when to rebuild it.

## 2026-12-23, asked for by the owner: a console that looks finished

- **Same colors, new layout.** Every color stays, and a test pins them. The case, its custody check and the clock stand in a strip under the bar, which frees the whole sidebar for the menu. The menu is in five groups instead of one list of 19 pages.
- **Pages have a real title.** Only the one conclusion of a page is set large. Notes and warnings are in normal text, and code type is kept for times, paths and records.
- **Numbers first:** the case, each host and the Memory page open with the figures that matter. The Memory page names its findings at the top and says when there is no memory evidence, so that zero never reads as clean.
- **Fixed on the way:** Sysmon findings showed the engine's code words, because the page's labels named keys that no longer exist. Findings and leads had their colors swapped on two pages.
- The pictures in the README are new. All 2086 tests pass with PowerShell and Chromium, and none is skipped.

## 2026-12-23, asked for by the owner: collecting memory at the push of a button

- **A "Collect memory" button on each host's Memory page.** The console starts the collector, Windows asks for the account in its own window, the page shows how far it is, and the result opens there by itself as that host's second collection. The first version only wrote a line to copy, and the owner turned that down.
- **What guards it** is in `CLAUDE.md` and in `afa/collecting.py`: only the console's own page on the same computer, only hosts of the case, nothing the customer excluded, no password in the console.
- **Found on real Windows only:** Windows PowerShell 5.1 does not know a script's own folder in a parameter's default, and started from PowerShell 7 it takes over module folders that it cannot use. Both would have broken the button. Both have a test now.
- **Tests:** the Windows workflow has a new job that presses the button in a real browser for the real collector, on this computer and over WinRM.

Known limits:

- The button brings one host at a time.
- The new collection is not merged into the case: the attack path, the findings register and Ask rest on the first one. In a case folder, two packages of one host count as two hosts.

## 2026-12-23, asked for by the owner: getting around the console

- **There is always a way back.** Inside a host, "Campaign" could be scrolled out of view, and nothing else led back to the first page. A bar that stays in view now holds "Main screen" and says which page this is.
- **The browser's Back button goes back one page.** Before, it left the console.
- **Phones and narrow windows:** the page comes first and the sidebar opens from a Menu button. No page is wider than the screen, and wide tables slide by themselves.
- **Tests:** 11 new ones, 8 of them in a real browser. All 11 fail on the page as it was. Without PowerShell 1947 pass and 37 are skipped. PowerShell was not available in this session, and nothing in this change touches the collector.
- The pictures of the console in the README were taken before this and do not show the bar yet.

## 2026-12-23, second run: v3.1, the engagement

- **`afa engage`**: 23 scoping questions, a first collection plan in the order in which evidence is lost, nine pages in plain English for the customer's staff, and requests that only a file in the evidence register can close.
- **The findings register**: every finding and lead per machine with all its records, a confidence by fixed rules, reviews by name, and a sign-off. Containment advice and a block list rest on findings that stand. No command and no step touches a machine that the customer excluded.
- **The readout and the report** as Word and PDF, written without a new dependency. The console has a Findings page, and `case-ask` answers "How do we contain this?" and "What should we block?".
- **Fixed on the way:** the v2.16 field guide told administrators to put the workstation's address into WinRM's address filter. That filter names the machine's own addresses, so remoting would not have worked.
- **Tests:** 1973 pass on Python 3.13, with PowerShell. Five fresh reviews found about 60 points, some of them serious: a way to slip a command into the plan's PowerShell line, harmless sites on the block list, and advice to rebuild a domain controller over an administrator's logon. All were fixed, or their limit is stated.

Known limits:

- It was tested on made-up cases only. The device menus in the pages were not tried on real devices, and the Word files were opened in LibreOffice and python-docx, not in Word.
- Cloud directories such as Microsoft 365 are asked for and not read. The report says so.
- A program in `C:\Users\Public` alone still counts as a compromise, and the advice follows. A reviewer has to look at it before anybody acts.
- Whom an address belongs to cannot be seen offline. The list of shared services is short.
- An analyst cannot add a finding of his own to the register yet, only review what the analysis found.


## 2026-12-23: the sweep runs by itself, memory capture, vCenter Server

- **v2.16, a sweep that picks its own hosts, is done** (pull requests 43 and 44). `Invoke-AfaSweep.ps1` works in rounds inside a scope the operator sets once: a light, read-only check of each host for the case's indicators, a full collection of the hosts that hit or that the evidence names, then again, until a round adds no host. A host ends as hit, clean in what was read, or not reached. DHCP and DNS server logs name the machine behind an address and the clients that asked for an indicator's domain.
- **v2.17, capturing memory** (pull request 45): Windows' own live kernel dump, or a capture tool the operator brings. Only when asked, before anything else, and the image never goes into a package.
- **v3.0 items 3 and 4, vCenter Server** (this pull request): sign-ins, many servers powered off, rights changed, SSH switched on, from the appliance's sign-in log and an event export. Leads only. That completes v3.0.
- **Seen on real Windows** in the workflow: the light check over WinRM finds a harmless planted file, hash and task and is quiet without them. The DHCP and DNS readers read lines that Windows Server wrote, in a zone other than UTC. The kernel dump works on Server 2022, Server 2025 and Windows 11.
- **Fixed on the way:** a collection that is given up no longer leaves its staging folder with copied logs on the host.
- **Tests:** 1820 pass on Python 3.13, with PowerShell. Fresh reviewers went over each part twice and found about 65 points. All were fixed, or their limit is stated.

Known limits:

- The sweep has never run across several real hosts, and its reading of Active Directory has only been written, not tried. No domain was at hand.
- Memory capture works only on the host itself, not over WinRM. No real capture tool was ever started, only harmless stand-ins.
- The DHCP reader has never seen a real lease line, and the vCenter reader never a real export. Snapshots and changed disks are not read from vCenter's events.
- The light check does not show in the console, only in the command line and the sweep's report.

Next, in the plan's order: v3.1, the engagement, starting with the scoping intake and first collection plan. The lab check still waits for the owner.

## 2026-12-22, fourth run: LSASS read and answered, what a reboot erases, hunting, the first part of the sweep

- **LSASS's code compared with its files** (v2.13 item 3, pull request 38): code pages and file headers only, never its data. On the Windows runner all 92 loaded files matched. `-NoLsassRead` leaves it out.
- **v2.15, was LSASS dumped, and what a reboot erases** (pull requests 39 and 40): one of four answers per host with what was missing and the accounts to reset, and the lists that are gone after a reboot, read first and compared with each other.
- **v2.18, hunting without a model** (pull request 41): steady connections, large transfers, one account on many hosts, failed logons and one-off commands, as leads. It was started before the plan put v2.16 and v2.17 ahead of it, so it came out of order (`decisions.md`).
- **v2.16 items 1 and 2, which hosts to collect next** (this pull request): `afa targets` lists every machine the records name that has no package, with the record, and writes the lists for the collector and the sweep.
- **Fixed on the way:** a name lookup with an outside answer counted as command and control, which every browser does. The Windows runner showed it once its Sysmon logged lookups. The live memory tier called a program that ended while it was read "failed". That failed one check on main after pull request 39.
- **Tests:** 1718 pass on Python 3.13, with PowerShell. Fresh reviewers went over every part, the hunting and the targets twice. Their points were fixed.

Known limits:

- The LSASS check ran with Defender's real-time protection off and never beside an EDR. No real dump of LSASS was used in any test, only a program that dumps itself.
- Hunting's thresholds were chosen on made-up hosts and one clean Windows machine. SRUM has no network table on that machine, so its rules have only seen made-up data.
- A target's name can be made up by the machine that connected. The list has to be read before it is used, until the scope of v2.16 item 4 exists.

Next, in the plan's order: the rest of v2.16 (the light check of each host, the scope, the loop, and the DHCP and DNS server logs), v2.17, then the vCenter appliance and events (v3.0) and v3.1. The lab check still waits for the owner.

For whoever builds v2.16 item 7: Microsoft documents the [DHCP audit log](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd183591(v=ws.10)) as `ID,Date,Time,Description,IP Address,Host Name,MAC Address` (10 new lease, 11 renewed, 12 released), and does not say whether its times are local. The [DNS debug log](https://docs.nxlog.com/agent/v6.10/xm/msdns.html) writes dates in the server's own format, and names as `(3)www(7)example(3)com(0)` or with dots. Both need the server's time zone and date order from the collector before a line can be joined to anything.

## 2026-12-22, third run: v2.13 and v2.14 done, Linux hosts read

- **v2.13, reading process memory** (pull request 30): with its own switch, the collector compares the code of every loaded program file with the file on disk and looks at what unexplained executable memory starts like. Read-only, no contents kept. On the Windows runner: 118 processes in 31 seconds, a harmless program that changes its own memory is found, and nothing else on the clean host stands out. The packages set up for LSASS are always listed with their signers.
- **LSASS itself is not read yet.** This run was started with instructions that forbid any read of it, so it was left out. During the run the plan was updated: the owner confirmed the check of its code pages. A run whose own instructions allow it builds it.
- **v2.14, the change journal in our own collector** (pull request 31): about 318,000 records on the Windows runner, loaded in 3 seconds, with paths put together for folders that were renamed or are gone. The encryption that the collector's unit tests imitate is found and dated from it. Velociraptor is optional now.
- **v3.0 item 3, Linux hosts from UAC collections** (this pull request): logins, commands, cron and units, keys and accounts, as leads beside the attack path. The vCenter appliance part of the item is not done.
- **Fixed on the way:** the VPN reader did not load on Python 3.10 and 3.11, which the project supports. Zone names such as `America/Chicago` did not work on Windows, which has no list of them: `tzdata` is now installed there. **Update an existing installation with `pip install -r requirements.txt`.**
- **Tests:** 1427 pass on Python 3.13 and 3.10, with PowerShell. Fresh reviewers went over each part twice. The points that were defects were fixed, or their limit is stated.

Known limits:

- The process memory reader ran with Defender's real-time protection off, and never beside an EDR. No 32-bit process was on the runner, so that path has only seen made-up data.
- Content mapped under a file's name can be missed when it is unchanged where the file starts. The output says so.
- The journal reader reads the newest 128 MB of a drive, and not the `$MFT` records of deleted files.
- The Linux reader has never seen a real UAC collection. It does not read the systemd journal, the audit log, `sudoers` or UAC's live response folder, and names them when they are there.

Next, in the plan's order: LSASS's code pages (v2.13 item 3), then v2.15 (was LSASS dumped, and what a reboot would erase), then the vCenter appliance (rest of v3.0 item 3), item 4 (vCenter events) and v3.1. The lab check still waits for the owner.

## 2026-12-22, second run: v2.11 and v2.12 done, a clean host reads as one, v3.0 items 1 and 2 done

- **v2.11, the live memory tier** (pull request 23): mapped program files, executable memory no file explains, threads that start in it and handles to LSASS, through Windows' own query calls. Off unless asked for. It never reads process memory. The Windows workflow ran it over WinRM: 118 of 132 processes in 2.1 seconds. The Volatility output is now in the console and the report too.
- **A clean host reads as one** (pull request 24): the broad rules named in the last entry are narrowed. On the clean Windows runner the mapped techniques went from 13 to 2 (both from the runner's own agent), and no root cause is named. One function now says what a host's evidence amounts to, and every report reads it.
- **v2.12, file system journals** (pull request 25): AFA reads a Velociraptor collection the operator ran. Renames date the encryption window; deleted, renamed and new programs are facts with their row.
- **v3.0 item 1, VPN logs** (pull request 26): Cisco ASA, FortiGate, GlobalProtect, NetScaler and SonicWall, joined to Windows logons by the inside address and the session's time.
- **v3.0 item 2, ESXi host logs** (pull request 27): logins, typed commands, servers stopped and snapshots removed, from single logs, folders or support bundles, and which case host the login came from. `examples/sample-esxi` goes with the sample case.
- **Timestomping calibrated** (this pull request): the tool called a creation time before the file's own record "impossible naturally". Installers, updates, archives and moves between drives all cause it. Those are now shown with the reason and not counted, and the times are compared as instants instead of as text.
- **Tests:** 1199 pass on Python 3.13 with PowerShell. The Windows workflow passed for 23, 24 and 25. The VPN and ESXi parts change nothing it covers.
- Fresh reviewers went over every part, the VPN and ESXi parts more than once. All their points were fixed.

Known limits:

- The Velociraptor, VPN and ESXi readers were tested on made-up data in the documented or published forms, never on a real export. The Volatility reader has not seen a real run either.
- The live memory tier has not run beside an EDR, and only with Defender's real-time protection off.
- The timestomping rule counts a lone program file with both marks. A single driver or tool that keeps an old whole-second time can still be counted, and an attacker's own set of four or more programs is listed as ordinary, with the reason.
- Windows' own desktop programs (explorer.exe, dwm.exe) show small executable regions as leads in the live memory tier.
- VPN sessions and ESXi logins stand beside the attack path. They never move its entry.

Next, since the owner's decisions of 2026-12-22: v2.13 (reading process memory), v2.14 (our own journal collection), then v3.0 item 3 (Linux and the vCenter appliance through UAC collections), item 4 (vCenter events), then v3.1. The lab check still waits for the owner.

## 2026-12-22: v2.9 and v2.10 done, v2.11 begun, the lab check ready

- **v2.9, the ransomware back half** (pull requests 17, 18 and 19): Amcache, SRUM and Shimcache on servers, refused and locked sources, privilege escalation and Kerberos, attacker tools, exfiltration, the encryption window and the host order. The Windows workflow passed on `main` after the last merge.
- **v2.10, frequency stacking**: services, drivers, tasks, autoruns and processes compared across a fleet, with a command, a case tool, an HTML report and a console screen. The collector lists drivers (380 on the Windows runner). `examples/sample-fleet` has eight hosts and one planted outlier.
- **v2.11 item 4**: `afa memory` reads an existing Volatility 3 run (malfind, ldrmodules, netscan) beside a package. Tested on rows built from the plugins' published columns, never on a real run. It is in the command line and the question planner, not yet in the console, the case view or the HTML report.
- **The lab check is written, not run.** Guide, activity script and checker: `docs/lab-check.md`. The activity script has only run under PowerShell on Linux with stand-ins, so its first real run is the owner's.
- **Fixed on the way:** a case pointed at the collector's output folder counted every host twice (folder and zip). A console case with no compromised host no longer names an entry host.
- **Tests:** 538 pass on Python 3.13 with PowerShell, and on 3.10. Fresh reviewers found 82 points across the six parts, and all were fixed.

Known limits:

- Some older, broad rules still fire on a clean server: every service install maps to T1543.003, and Windows' own scripts can match T1059.001, T1140 and T1027. Worth narrowing before v3.1's reports.
- SRUM's network table, a domain controller's log, rclone and MEGAsync files and an encrypted server were only tested with synthetic files. The Windows runner's own SRUM database has no per-program network table.
- Stacking has been run on synthetic fleets and on copies of one real Windows host, never on a real fleet.

Next: v2.11 items 1 to 3, the live memory tier in the collector (off unless asked for), then the memory output in the console and report. Before that, consider the broad rules above.

## 2026-12-21: plan written, v2.8 merged

- v2.8 (pull request 15) is on `main`: 287 tests pass and 1 is skipped on Linux without PowerShell; both Windows workflow jobs passed.
- Already done from the earlier roadmap: parallel fan-out, and collection of a domain controller's 4768 and 4769. What remains of each is in the plan.
- Next: v2.9 item 1, then in plan order.
