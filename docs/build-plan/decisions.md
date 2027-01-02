# Decisions

Newest entry first.

## 2027-01-01: the day something was noticed is not the day it began

The owner read "On which day was it noticed? It sets how far back the logs are read" and asked what is wrong with that. The day it was noticed is the day the defenders caught up. The intruder was there before it.

- **The answer is the latest day the intrusion can have begun**, and the question now says so. The logs are read to that day and 30 days before it (`LOOK_BACK`), as before.
- **Thirty days of complete records before the first attacker record count as enough** (`QUIET` in `afa/further.py`, the same number as `LOOK_BACK`: both say how much before the first sign is looked at). With fewer, that record may only be the first one that was read. Thirty is a judgment. A log that was read from a week before the first record cannot show a quiet month, and many break-ins are older than two weeks when they are noticed.
- **Only patient zero gets the caveat.** The beginning of the intrusion is looked for there. On a host the attacker reached later, the logon from the host before it explains the first record.
- **A caveat and never a finding.** Patient zero, its time, the attack path and every confidence stay what the records make them. The case says how many days of complete coverage there are, and whether a longer lookback period can help or the host's own log begins there.
- **The first hosts of an investigation are read 365 days back** (`-FirstDays`). A log that holds less ends the reading by itself, so on a busy host it costs little, and on a quiet one it is what shows the beginning. Chosen hosts (`-OnlyCollect`) keep `-Days`.
- **Patient zero and a domain controller are collected once more when too little lies before the attack there**, then 365 days back, and up to five times instead of two. Five is the most `-FurtherTimes` allows at all. It ends earlier when a collection brings no package, when 365 days were read already, or when the host's own log begins there.
- **A domain controller is known only after its first collection**, from its own manifest. So it is read further back on a second collection and not on the first. The light check does not say what a host is, and a name from the questionnaire was typed by a customer.
- **The plan's line for the domain controllers and the hosts that were hit asks for 365 days.** These are the hosts where the beginning is looked for.

## 2027-01-01: two meanings of "scope"

The owner asked how the scope can be known at the start, when establishing it is the point of an investigation. The console used one word for two things.

- **Authorized scope** is what the customer allows to be contacted. It is known in the first call. Every label, message and sentence of the console, the loop and the answers now says "authorized scope".
- **Scope of compromise** is what the investigation finds out. No screen calls that "scope" alone.
- **The Scoping questionnaire is the Intake questionnaire.** It does not establish a scope. Its sections are "Required before collection" and "Environment and incident details".
- **The engine's names stay**: `scope.json`, `-Scope`, `afa engage scope`, `out_of_scope`. Folders, runs and commands written before stay usable. A run recorded before says "outside the scope" and is shown as it was written.

## 2026-12-31: the console's menu and its words

- **The words of the trade, not everyday ones** (the owner's decision). "To block" and "What to do" made a reader translate. A screen now says IOC blocklist, hold for review, hunt-only IOCs and response actions.
- **Contain, isolate and quarantine are three things.** Containment is the phase. A host is isolated, a file or a mail is quarantined, an indicator is blocked, an account is disabled, reset or revoked. No screen uses one for another.
- **A phase beside the timing, never in its place.** The steps stay in three groups by when they may be done (together, after the evidence is saved, before anything is restored), because that order keeps evidence and does not warn the attacker. The phase is a tag on each step. Rebuilding a host counts as eradication here.
- **The engine's keys do not change** (`entry`, `reached`, `hold`, `when`). Packages, runs and registers written before stay readable. Where code matches a sentence of the sweep, it reads the old form too.
- **Host, not machine**, in what the tool shows. A virtual machine stays one. The customer's pages keep everyday words: they are instructions for people outside the trade.
- **Six hosts, then a search box** (`HOSTCAP`). Six is what fits beside the other groups on a laptop. The six are the first in triage order, so the ones that matter are in view without a search.
- **Only Case and Hosts are open at first.** Everything else is one press away and says its name. A reader's own folds are kept in the browser, not on the server: they are a habit, not part of a case.
- **No counts in the menu yet.** "59 to review" needs the findings register, which takes 25 seconds on 250 hosts. It comes with the Findings page in the next pass.

## 2026-12-25: hunting on Macs and Linux servers (v3.8)

- **A module of its own beside `hunting.py`.** Windows' tests rest on event IDs, SRUM and Sysmon. Here the evidence is lists and logins, so the rules and the thresholds are shared and the reading is not.
- **Families of distributions, and no roles.** A Linux server does not say what it is for. Debian and Red Hat differ in nearly every start entry, so mixing them would bury a real outlier.
- **Compared raw, kept masked.** Comparing the masked form alone would make two lines equal that differ in a hidden word, and that word can be the attacker's. So a hash of the whole line is kept beside the masked one.
- **Packages are one lead for each server**, at the end of the list. A database server has dozens that no other has.
- **Seven of Windows' fourteen tests cannot be made here.** They stay on the list as not possible, with what would make them possible.
- **An address outside that knocks is no lead.** Every server that the internet reaches has hundreds of them each night.
- **Sessions at a machine's own keyboard do not count for "one account on many machines".** On Macs of a company the same local account name belongs to different people.
- **The lists of packages are read and never asked for** where asking writes: `dpkg`'s and `apk`'s own files. On Red Hat it stays missing, and that is said.
- **A strong lead goes on to an address inside, and not to the server again.** The server was collected whole at the start of the hunt.
- **A hunt on servers and Macs alone has no page of its own.** Collecting them opens a case, and the hunt is already on its page there.

## 2026-12-25: Macs, all the way (v3.7)

- **One drive for all three systems**, and one script for Macs and Linux servers together. What differs between the two is which programs say a computer's name and addresses. The rules are held against the same list of cases as those of the Windows script.
- **A search domain can stop the drive and never settles a doubt.** It is a setting for looking up names and no proof of a membership. The same holds for names that a router gives (`.lan`, `.internal`) and for the free text that is a Mac's "computer name".
- **The settings travel twice**, as JSON for PowerShell and as plain lines for the shell, which has no reader for JSON. The last line says how many rules there are, so a file that was cut off collects nothing.
- **A SHA-256 beside each file**, made on the computer it came from. A Windows package has that in its manifest.
- **The host's first answer decides whether it is a Mac.** Asking beforehand would have meant one more login with one more password for every server. The answer counts only behind the mark of this run.
- **An account whose program runs from an odd folder leads a trail on**, as the owner asked. A program whose file is gone does not: every update leaves that.
- **Taking the mark off a download is a lead only in folders that everyone can write to.** Elsewhere developers do it daily, and Homebrew's own guides tell people to.
- **Of a configuration profile only names and kinds leave the Mac.** The settings hold Wi-Fi and VPN passwords. A list of what to strip would never be complete, so there is a list of what to keep.
- **A profile of a managed Mac is a fact.** Every company's Mac has certificates and filters. Who manages it is always said, because an attacker's own management would look the same.
- **The two private lists have one tick each**, off by default, on the page, on the drive and in the command. This changes the decision of v3.6. They are read as files that an attacker wrote: SQLite itself is the reader, with an authorizer, one table, fixed columns and limits. A reader of our own would have had to handle its second file (`-wal`) as well, with more to go wrong.
- **Nothing was tried on a list of a real person.** The columns come from public descriptions. GitHub's Macs show the list of permissions when their account has full disk access.

## 2026-12-25: what comes after the plan's last release (v3.7 and v3.8)

- **The USB drive comes first.** A collector that needs SSH does not reach a Mac whose owner never switched Remote Login on, and that is most of them. AFA does not switch it on, so the drive is the way.
- **Downloads and privacy permissions come in after all, behind a tick each.** v3.6 left them out because they hold what a person did and because an attacker could prepare the files. The first is answered by asking the operator, the second by reading them as a hostile file on his computer. How a program came onto a Mac is the first question of such a case.
- **The hunt for Macs and Linux servers is a release of its own.** The tests were made for what Windows records. Each one has to be thought through again for what these systems keep, and a test without data has to say so.

## 2026-12-25: macOS, and what comes from devices (v3.6)

- **A Mac is one more host among the Linux ones, not a kind of evidence of its own.** Logins over SSH, sudo, histories, cron and keys have the same form on both. So the case, the sweep, the timeline and the reports took Macs without a change.
- **A script of its own.** Of the Linux script hardly a line fits: macOS has no `/proc`, no `timeout` and no systemd, and one script for both would be longer than Windows lets a command be.
- **The program of a process comes from `lsof`.** `ps` shows the name that a process gives itself.
- **"Signed by Apple" is checked and not read.** A review showed that anybody can write Apple's name into a certificate of his own. `codesign` checks it on the Mac without asking anybody over the network. It cannot say then that a certificate was withdrawn since, and the guide says so.
- **Only entries that Apple's own programs wrote into the unified log count.** macOS itself notes which program and which account wrote a line, which Linux's text logs do not have.
- **No memory checks.** Apple protects the memory of programs, and getting around that would change the Mac.
- **Full disk access is asked of the owner and never taken.** What stays closed without it is named.
- **The list of downloads and privacy permissions are left out for now.** Both are databases that an attacker on the Mac could prepare, and the first holds what a person did in the browser.
- **All leads.** Homebrew, developers and a company's own support tools do nearly everything that stands out.
- **The page is called "Linux, Macs and VMware" now.** Whoever looks for a Mac has to find it.
- **Storage systems get a page for the customer and a place in the first plan, but no reader.** Each vendor's log is different, and none was at hand to test against.
- **Two more questions for the first call:** which storage holds the files and backups, and whether there are Macs.

## 2026-12-25: the rest for Linux, and vCenter (v3.4 and v3.5)

- **The memory checks are off unless asked for, and give leads only.** Reading `/proc/<pid>/mem` can raise an alarm, and much ordinary software makes executable memory. A program that compiles code is "not judged", never clean.
- **The check of packages is off unless asked for.** It reads every program, which can wipe the times at which they were last used. On Red Hat it is not run at all, because `rpm` writes into its own folder when it is asked.
- **The script goes packed only from Windows**, where a command may have 32,767 characters. From elsewhere it goes as it is, because a small system may have no `gzip`.
- **The clock is measured on the first answer of the script** and written behind the host's stream, so that nothing in the stream can pass for it.
- **Servers that only SSH names are listed apart and never contacted by the Windows loop.** It would knock there with WinRM, and `ssh` asks questions that nobody would be there to answer.
- **A login that both ends recorded is no step of the attack path.** The path begins where a Windows host was compromised, and AFA works out no such time for a Linux server.
- **The capture script runs on the host itself only**, as on Windows. A tool that loads a driver is started by a person who sits there.
- **vCenter's certificate is confirmed like an SSH key.** Most of them are signed by vCenter itself, so the usual check would fail for everybody and people would switch it off. A person compares the fingerprint once, and from then on only that certificate is taken. One that is out of date is refused.
- **vCenter's older interface (SOAP) is used, not the newer one (REST).** Only the older one gives events, on every version in support.
- **A vCenter Server makes no case by itself.** There is no host behind it whose records could be read.
- **What a vCenter Server keeps back does not make the collection a failure.** The file is whole in itself and names what is missing. "Is it complete?" still says no.
- **The page is called "Linux and VMware servers" now**, because vCenter Server is on it too.
- **Nothing is read in a machine's memory file**, not even its first page. Its name and size are enough to tell a disk or a pointer from it.

## 2026-12-24: Linux and ESXi servers from the console (v3.4 and v3.5)

- **Servers are collected one after the other.** Each may ask for a password, and two questions at once in one window cannot be told apart.
- **In an investigation they come first.** The person who pressed the button is still there to type. After that the loop runs alone.
- **The trail begins only at an account that did something telling, or was guessed.** Every administrator's history is full of `ssh`. Following all of it would collect the whole company.
- **What cannot be told apart from something excluded is left alone**, as in the Windows loop. An address without a name is one, when a name pattern is excluded.
- **ESXi gets its script as plain text.** Its `shell.log` keeps every command. A wall of encoded text there would look like an attack to the customer's staff, and would hide what AFA did.
- **An indicator is taken only from the masked form of a command.** The first version took web addresses from the command as it was typed, and one with a password in it would have been shown. A test found it.
- **A stand-in for ESXi, and it says so everywhere.** VMware's terms do not let a public workflow download ESXi. The commands are held against Broadcom's reference instead.
- **Real distributions in containers, on every change.** Mock files had not shown that a small system can lack `find`.

## 2026-12-24: a Linux host over SSH (v3.4, item 2, first part)

- **One connection with a terminal, and the script inside the command.** Tried first against a real server with a password for the login and another for sudo: both are asked in the operator's window, neither is echoed when it was asked for, and the stream came back whole through the terminal. The command is about 14,000 characters long, and Windows allows 32,767.
- **sudo gets the script as its input.** So sudo's own log on the host says `sh -s 30` and not a wall of Base64, which AFA would list as hidden code the next time.
- **The host key settings are AFA's, whatever the workstation's ssh is set to.** Some administrators switch the check off for convenience. An investigation cannot.
- **The stream begins at a mark that is made for each run**, printed by the shell that sudo started. The first version looked for the script's first words, and a login script of the account could have put sections of its own before them. It is no proof: whoever controls the login account or root there decides what comes back.
- **Echo off before anything else.** Whoever expects sudo to ask, and types while it does not, would otherwise have the password in the evidence file. A review showed it.
- **A command before the button.** The button needs the window, Stop, the exclusions and the case, and all of that rests on this part. The page can start this very command.

## 2026-12-24: our own collector for Linux (v3.4, item 1)

- **One stream to standard output, no archive and no folder on the host.** It works through any SSH session, a pipe or a USB drive, and leaves nothing to clean up. The plan allows a folder where a stream will not do. So far one does.
- **A form of our own instead of tar.** `tar` cannot carry what was never a file, writes names as they are, and says nothing about a source that was refused. Every line from the host stands behind a `|`, so a crafted file name or log line cannot look like the stream's own.
- **Logs of the last 30 days, by the file's last change.** Older ones are counted and said.
- **No here-documents, and no list of files in a variable.** An older bash writes each of them to a file in `/tmp`, and with a full disk it would have skipped most sources without a word. A review found it.
- **Names with a line break are counted and never read**, links are named and not followed, and a second name (hard link) of another file is not read from a home folder. Otherwise any account could have made root read `/etc/shadow` into the file.
- **The journal and `auth.log` are one source for one login.** What both have counts once. What only the journal has, while the text log was being written before and after it, is a lead: someone may have cleaned the text file. The journal's time also gives an old-style line its year. An ordinary host must not be accused: records are matched by their instant, each text log speaks only for the time between its own first and last record, and two logs that are whole quarter hours apart are one record in two zones.
- **A program whose file was replaced is a count, not a lead.** Every update does that to every service that was not started again. When nothing is at that place any more, it is a lead.
- **The script does not measure its own hash.** Whoever could change the stream could change the hash too. The register takes it when the file arrives.
- **Left for the next runs:** the console's button over SSH, `audit.log`, the package manager's own check, containers by name, the memory checks and the clock over the connection.

## 2026-12-24: collecting chosen machines (v3.3, item 6)

- **It is the investigation's own script with a switch**, not a second way to contact machines. The fence, the lists and the reasons are the same ones, and there is one place to get them right.
- **"This list is the scope" is a tick, and only for typed names.** Asking for the same names twice helps nobody. A name out of the evidence was typed by whoever connected, so the page takes the tick away then.
- **Another name for an excluded host, or for this workstation, is found by its address.** This now holds for every machine that the loop would contact, not only for this page.
- **What comes back becomes a case with its report**, or joins the open engagement, as after an investigation.

## 2026-12-24: further back in time (v3.3, item 5)

- **Two days before the attack shows, and at most twice for each machine.** The attack's beginning can move back once older records are there, so once may not be enough. More than twice would only follow a log that never becomes whole.
- **The second collection leaves out memory, the file scan and the journal.** The first one has them, and the time on a compromised machine is better spent on its logs.
- **"The log itself begins later" now rests on the log's own oldest record.** Until now "Is it complete?" took a collection of too few days for a log that holds no more, and said that nothing could be done. It also took a rare kind of record for a short log. When that oldest record was not noted, only records that are written all the time speak for the log.
- **A package's own name and addresses are held against the exclusions too.** It can have been collected under an address or an alias that no exclusion names.
- **A key log that was refused is a no** to "do the logs go back to before the attack". Before, one readable kind of record was enough for a yes.
- **It is on without a question.** The person allowed the machine when the scope was set, and it is one that was collected already.

## 2026-12-24: two collections of one host (v3.3, item 4)

- **Pictures of the running host are judged for each collection by itself.** Process numbers and names are given out again, so a parent, a connection or a finding is never put together from two moments. The logs are joined first, so that each picture is held against all records.
- **A gap between two collections is said, never bridged.** The later stretch begins with the log's own oldest record, not with the number of days that were asked for.
- **What the newest collection was refused is "read in part".** A light collection that did not ask for it takes nothing away.
- **Two packages of one name with different domains are two machines** and the second is refused. When the packages do not both name a domain, they are joined and the case says that only the name speaks for it. Refusing them would break every workgroup computer.
- **An address that two hosts of the case had ties a logon to neither.** Until now the last host in the list won, with a single collection too.
- **A review of a log record survives a second collection. A review of a setting, a file or a running program does not**, because "removed" and "it is still there" cannot both hold.
- **A sign-off now covers the hash of every file.** The list of the files was never handed to it before, so a changed package with equal findings kept the signature. Sign-offs from before this version have to be given again.
- **Rare things go by each host's newest listing.** Otherwise every update between two collections would look rare.
- **What the "Collect memory" button brings is not added by itself.** A button beside it does that, because adding goes through the evidence register.
- **The demo repository was not given to this session.** See `owner-actions.md`.

## 2026-12-24: investigating and hunting on its own (v3.3, items 1 to 3)

- **No question between the rounds.** The owner wants the whole investigation to run by itself. What a person decides, once and before it starts, is the scope and what must never be touched. "Ask me before each step" stays as a choice.
- **The end is an engagement.** A report needs a register and a scope, so the run makes one around what it brought. Exclusions go along. An OU among them cannot be told from a name later, so then that question stays open there, and nothing more is collected until somebody answers it.
- **The packages of an open case are copied into a new run.** The loop adds packages to its folder, and a case's own folder must stay as it was recorded.
- **Usual limits: 100 machines, 100 rounds, 30 days, 20,000 events.** A limit that ends a run is said, and the timeline is then not complete.
- **Following a lead is a choice, on by default on the page of the hunt.** Until now a lead never went into a sweep. The owner asked for a hunt that collects by itself. Only leads with a second sign are followed, never an account, and never a program that most machines have.
- **The hunt collects its own light packages** and keeps them apart. A host that matters is collected again in full.
- **Thresholds of the statistics** (`afa/measures.py`), chosen on the sample fleet and to stay quiet on everyday work: a burst is 30 records in an hour, because fewer are an ordinary logon script; an account's hours are known after 20 logons on 5 days; 4 hours away, because shifts move by two or three; 40 names of 20 characters or more with 3 bits per character, because content networks use shorter ones; 12 domains that look drawn at random, by vowels and by turns between letters and digits, because entropy alone does not tell them from long names made of words; three numbers at once, because one is often far off.
- **What the loop goes by.** On GitHub's clean Windows machine the first version took 427 files of the temporary folders as indicators. On a real network that collects ordinary machines, or all of them. So a file counts only on a compromised host and from an hour before the attack there (by either of its two times, because one can be set back), and only when it can run or carry something or a command there names it (a second live run gave 203, because a browser was open on the machine and its cache files were new), a shared account only when the attack used it, and a weak indicator that shows on a quarter of the machines, and five or more, is ordinary. An address, a domain and a hash are never ordinary: when every machine has the attacker's address, every machine is hit.
- **"This computer" is collected first and never by the loop.** The loop's rule that it does not contact its own workstation stays.

## 2026-12-24: the USB drive (v3.3, item 6)

- **Item 6 came before item 1.** It contacts no other machine, and it gives a new case its first host. The Collect page contacts customers' machines, and its fence should not be written at the end of a run.
- **The exclusions are checked on the computer itself.** Only there are its names and addresses certain. A rule that cannot be read, a list that is missing and a domain that cannot be asked for all stop the run.
- **A plain name on the list also means everything in the domain of that name.** The sweep takes it as one machine only, and the plan says so. On a drive nobody reads such a note, so the wider meaning counts.
- **"Cannot be told" stops the drive too.** A computer that was cut off has no address left but those of its own virtual switches, and one in a workgroup knows no domain. With a rule about networks or a domain, such a computer is not collected. Somebody can still collect it by hand after asking. A pattern whose beginning does not fit the computer's name (`web*.corp.example` for DC01) does not stop it.
- **A copy counts as taken only when the case has it.** It is kept when the adding fails, because the register may name it already.
- **What comes back is copied first.** The case has to open again when the drive has gone. The copy is hashed before it is added, and the drive is never wiped by AFA.
- **A folder that exists on the drive is never written over**, because it can hold collections.

## 2026-12-24: the end of v3.2 (item 10 and the rest)

- **DB-02 of the sample case has no change journal of its own**: its first collection left it out, and the sample Velociraptor collection brings it. A made-up journal of its own would have said something else than that collection about the same drive.
- **Missing evidence no longer names a collector version.** It says that a new collection brings it, which is what a reader can do.
- **Two rows of the map stay "part":** a host report and a brief that a model writes are only on the command line. The page's own reports rest on the fixed rules, so that two readers get the same text.

## 2026-12-24: what runs, who answers, and what the button can do (v3.2, items 7 to 9)

- **Stop asks, it does not kill.** Ending the collector's window leaves its staging folder on the hosts. A file tells it to stop, and it cleans up first. On this computer the run ends at once, because nothing lies outside its own folder.
- **A memory image is not stopped from the page.** A capture tool that is cut off could leave its driver loaded.
- **Several hosts share one run and one account.** Each has its own package, state and reason. The computer on which the console runs is collected by itself.
- **A local model never goes through a proxy.** The program library follows the computer's proxy settings, and those can name one for every address. The evidence in the questions would have gone there.
- **A model that Ollama hands on to its cloud is no local model.** Ollama lists both in one list. AFA leaves the remote ones out and refuses them by name, on the command line too. No redirect is followed.
- **A case can hold packages with several case IDs.** A run with several hosts uses the first host's ID for the new packages and keeps each host's own beside it, so that every result is found again.
- **The page asks Ollama on its usual port for its models** when an Ask page is opened. That stays on this computer.
- **The run chip opens a finished result**, as before, and the page "What runs" while something runs.

## 2026-12-24: the engagement from the page (v3.2, items 3 to 6)

- **Adding evidence needs an engagement**, because the register has to live somewhere. A case without one begins it on the same page.
- **What cannot be used is recorded all the same**, because it arrived. It does not settle its request.
- **A second package of one host is refused** until v3.3 can read two collections of one host as one.
- **Nothing is added when `sources.json` names something else than what is open**, or when the case behind it could not be read. The file is written whole, so it would lose what is not on the screen.
- **A sign-off is refused when anything changed since the page was loaded.** A name stands under what the person saw.
- **Two results are new:** the ATT&CK map as CSV and a brief as Word and PDF. The command line has no options for them.
- **Host reports from a case are on the case's clock**, those from `afa report --package` on the host's own.
- **The page's reports answer by the fixed rules only.** A model can still write them through the command.

## 2026-12-24: starting without a command (v3.2, items 1 and 2)

- **A single package opens as a case of one host** from the start page, not as the one-host view of `--package`. Other evidence can then come beside it, and the findings and the engagement work for it too.
- **What is open is replaced as a whole.** A tab that still shows the case from before gets no answers and says so. Otherwise a question asked under one case's name would be answered from another.
- **A manifest that names no files is refused**, by the command line too. Nothing checked used to count as verified, so any program's own `manifest.json` passed.
- **On this computer only, the console answers only to its own address**, for reading too. A web page that points its name at 127.0.0.1 could read a case before.
- **A collection that the button brought is shown only in the case it was made for.**
- **The start files offer to download what is missing and ask first.** That is one question instead of a line to copy. AFA's parts go into `.venv` beside it.
- **The sample case is not remembered** under "Opened lately".

## 2026-12-23: the console runs the whole tool, on every kind of host

- **The owner's order:** the console controls the complete functionality, the Collect button works for Linux and the other machines too, it looks professional, and the colors stay.
- **The console before the new hosts.** The Linux and ESXi collectors need the same start page, list of runs and guards. Built first, they are built once.
- **The analyzer still contacts nothing.** The console starts a collector beside it, as it does today. Any machine that is contacted is contacted by a collector, in its own window, after a press.
- **Our own Linux collector instead of running UAC.** The same reason as for Velociraptor on 2026-12-22: AFA must not rely on another tool. UAC archives stay readable.
- **The system's own `ssh` instead of a library.** It asks for the password itself, checks the host's key, knows the operator's keys and brings no dependency.
- **Cloud mode is not switched on from the page.** It is the one part of the tool that sends evidence out, and one wrong click would be enough.
- **AFA makes no snapshot and switches on no SSH.** Both change the customer's machine. The pages for the customer's staff say how.
- **Firewalls and gateways are not collected from.** Their exports are read.

## 2026-12-23: the engagement

- **One folder on the analyst's computer holds an engagement**, as readable JSON files. No database, no server, and nothing of it belongs in this repository.
- **Word and PDF are written by AFA itself**, with the standard library. The PDF library that fits our license brings two more packages and has the same standard fonts. The price: a character those fonts do not have stands as its number in the PDF. The Word file has it.
- **The logs are read from 30 days before the first sign.** A break-in is often older than what was noticed. 30 days is a judgment, and the collector takes up to 365.
- **No line to copy until somebody said what must never be touched.** One plant's control system touched by mistake costs more than an hour's delay.
- **Confidence has three words and fixed rules.** A number would look more exact than the records are.
- **A review stands beside a finding.** If a person's word could raise a lead to a finding, the report would no longer show what the records say.
- **One finding per machine and technique.** The first version joined all machines in one. A reviewer who set aside a false one would then have set aside the real ones with it.
- **A sign-off is needed for a final report**, also when nothing was found, and it ends when anything behind it changes.
- **A hop counts only from a machine that was hit.** The review found that a harmless updater on one machine, followed by an administrator's logon, led to the advice to rebuild a domain controller.
- **A new account is not the attack's by itself.** The ATT&CK rule lists every created account. The register asks when it was made, on which machine and by whom.
- **The block list needs more than a folder.** Updaters and installers work in the same folders. What is held back is shown with its reason, because a list that hides its doubts gets blocked whole.
- **The list of shared services is short and kept in the code.** It cannot be complete, so both the list and the report say that an address must be looked up first.
- **krbtgt and every password after activity on a domain controller**, also without a record that they were taken. The step says that no record shows it.
- **`C:\Users\Public` still confirms a compromise by itself** in the root cause, as decided before. The block list asks for more. A vendor's program there would lead to the advice to isolate the machine, so a reviewer has to look first.
- **Hunting leads and rare items stay out of the register.** There can be dozens, and they have pages of their own.
- **The version number is 3.1.0** in the package and the report. It stood at 0.1.0 since the start.

## 2026-12-23: vCenter Server

- **Events come from an export with a command the field guide gives.** It keeps the type and writes UTC. PowerCLI's plain export has neither.
- **The type decides, never the text.** vCenter translates its texts, and a user can put words into some of them.
- **Leads only**, as for Linux: nothing here has a second source, and administrators do all of it.
- **Snapshots and disks are left out.** They show only as tasks with a translated text, and no page with stable names for them was found. ESXi's own logs show removed snapshots.
- **The sign-in log and the sign-in events are listed apart.** One sign-in can be in both, and adding them up would count it twice.

## 2026-12-23: capturing memory

- **Windows' own dump goes through the Storage module only.** It is documented, a script can call it, and it worked on Windows Server 2022, Server 2025 and Windows 11. No undocumented call was needed.
- **It always needs the consent to write on the host's disk**, because Windows stages the dump on the system drive. This was seen on the runners. Microsoft's page does not say it.
- **An hour of storage logs comes with it.** With the logs left out, Windows makes no dump: it never creates the folder it writes to.
- **The memory of programs is not offered with it.** The documented call has no such option. Task Manager has, by hand.
- **Only on the host itself, not over WinRM.** A tool and its image would have to be written to the host and copied back, which is the overwriting this feature tries to avoid. Remote capture can follow when someone needs it.
- **The need for memory is an estimate**: five times what Windows' own counters show for the kernel, at least 2 GB. On three machines the dump was at most 4.2 times that sum.
- **The free space of a share is not checked**, and the package says so. Windows' own dump has no time limit, because the documented call has none.
- **An image under a tenth of the memory is called incomplete.** Compressed formats are smaller than the memory, but not by that much. The number is a judgment.
- **The tool's own driver is not counted as an attacker's service**, only when the collector saw that very file running during the capture.
- **An unsigned tool is recorded and not refused.** The operator named its hash, and that is the stronger statement. A file changed after signing is refused.

## 2026-12-22: DHCP and DNS server logs

- **The last write of a file confirms the zone and the date order.** Microsoft states neither for these logs. A guess of one hour would give an address to the wrong machine.
- **A lease counts for eight days**, Windows' usual lease time, when nothing ended it and the logs cover the whole time. The log does not write how long a lease runs, and a missing day could hold its end.
- **Clients that asked for an indicator's domain come third**, after the machines that a compromised host touched: a lookup shows interest and no connection.
- **More than 25 clients of one name are not listed.** A download address can be a site everyone uses. The light check still finds the hosts that hold it.
- **These rows are not part of the indicator sweep's hits.** The DNS server would look affected, although only its clients were. They have a tool of their own.
- **DHCPv6 logs are not read.** Their fields differ and no sample was at hand.

## 2026-12-22: the sweep that runs by itself

- **The light check is a script of its own**, not part of the collection. It is small enough to send to hundreds of hosts, and its result cannot be mistaken for a package.
- **A hit on an account alone comes late in the order.** A reused service account signs in on many servers every day, and such hits would use up `-MaxHosts` before a host with the attacker's file.
- **All hosts are asked again in a later round only when it has new indicators**, then with the whole list, so that each answer stands alone. A host that did not answer is not asked twice, because each try can take half a minute.
- **A short name in two domains of the scope is not resolved.** It is named and left to the operator.
- **An address of the scope is contacted by its name when the name leads back to it.** WinRM to an address needs more setup. A name that only its own DNS ties to the scope is contacted by the address that was checked, because that DNS may belong to the attacker.
- **What cannot be told from an excluded host is not contacted.** A plant's control system is the usual exclusion, and one host too few costs less than one of those too many.
- **Networks of up to 1,024 addresses.** Trying every address of a larger one takes long and tells little. The domain or an OU is the better scope.
- **Fifty hosts and five rounds** are the limits unless the operator sets others. A full collection of fifty hosts already fills an analyst's day.
- **Events are read newest first, 50,000 at most of each ID, each with a share of the time.** A domain controller will not be read back a whole week. The answer says how far it got.

## 2026-12-22: which hosts to collect next

- **Names from logon records are not trusted.** The machine that connects sends them, and the collector signs in with the operator's account wherever the list points. Only valid machine names and addresses are written, and the guide says to read the list first. The scope of v2.16's later parts will be the real fence.
- **Outside means public, unless a case host is in the same /24.** Some companies use public addresses inside. Outside addresses are shown apart and never written.
- **4648's network address is tied to the target only when the host also has a session to it.** Windows writes the target's or the caller's, and the record does not say which.
- **The first group takes any record without a time**, such as an open connection from a compromised host: it was open at collection, so after the compromise.

## 2026-12-22: hunting without a model

The numbers were chosen on the sample fleet and on what the clean Windows runner records. Each is a constant in `afa/hunting.py`.

- **Steady means the gaps' median deviation is at most a fifth of their median.** Remote-control tools add a random part to their interval. A wait shortened by up to half at random still fits. Connections that people cause are far more uneven. Twelve connections over half an hour are the least that shows a rhythm.
- **Only outside addresses count for timing.** Inside a network everything has a rhythm.
- **SRUM is judged from 24 hours up**, and "nearly every hour" is 90 %. Less than a day cannot show a habit.
- **A large hour is at least 50 MiB, ten times the usual, and ten deviations above it.** The deviation alone is zero for a program that is usually silent, so the other two are needed. The 50 MiB keep small talk out.
- **Four hosts within an hour** is more than an administrator usually opens at once. The numbers of other accounts are shown and are not a condition, because a backup account would hide the one that matters.
- **Twenty failed logons within an hour** is above what a person mistypes. Ten different accounts from one address count too, however slowly, because spraying is done slowly on purpose. Neither is measured against other addresses: that would let a wide spray hide itself.
- **One account is judged per source address and time of day.** Otherwise its nightly job would hide everything else it does.
- **Built before v2.16 and v2.17, out of the plan's order.** The run had started it when the plan put two releases before it. It was finished and not thrown away. It needs nothing from them; wider collections from the v2.16 sweep will give it more peers. v2.16 is next.
- **A command that ran once means something only among 100 or more.** Between hosts, stacking's own rule holds.
- **The same program doing the same on several hosts is one lead** that names them all.
- **The sample fleet grew by a week of activity.** Stacking's own answers did not change.

## 2026-12-22: name lookups are not command and control by themselves

- **An outside answer no longer makes a lookup (Sysmon 22) evidence of T1071.004.** Every browser and updater does that. The clean Windows runner showed it once its Sysmon also logged name lookups. A lookup counts when the program was started from a folder where users can write, or when the answer is an address that already counts as C2 on that host.

## 2026-12-22: what a reboot erases

- **Always on.** It takes seconds, reads only lists, and is what a responder loses first.
- **Hidden means: it answers, it still runs afterwards, and the system's list had it neither before nor after.** Processes start and end all the time, so anything less would name them.
- **Exit code and exit time together say whether something still runs.** 259 means "still running" and is also an exit code a program can choose.
- **Asked numbers go to 8,192 above the highest one in use**, at most for 20 seconds. A program can have a higher number only if it was given out and hidden.
- **The loader's own list is compared only when process memory is read**, because Windows takes that list from the process's memory. For LSASS it is not asked at all.
- **`pslist` and `psscan` of Volatility are not read.** They have the same columns, and a plugin is known by its columns only. `psxview` compares the two itself.

## 2026-12-22: was LSASS dumped

- **"Dumped" needs a file that names LSASS, or a record of one next to a program that opened it.** A command alone shows the attempt and stays "signs only", although the command itself is a finding.
- **Unknown signatures are leads.** Updaters run from folders where users can write and delete themselves. A finding needs a broken signature, an unsigned program in such a folder, a Windows name in the wrong folder, `C:\Users\Public` or a drive's root, or the dump-writing part of Windows in the call trace.
- **Dump files are searched from 1 MiB up, with 30 % of the file scan's time.** Opening every small file would take too long. A real dump of LSASS is tens of megabytes. Smaller files are opened only when their name says dump.
- **Ten minutes** join a dump file and a program that opened LSASS. A judgment, kept as `WITHIN`.
- **Accounts from network logons are not listed.** They normally leave no credentials in LSASS.
- **The Application and Code Integrity logs are now exported raw too**, because records from them are cited.

## 2026-12-22: LSASS's code

- **A read is refused inside the one function that reads**, not by its callers. It lets through pages that can run and the first page of a loaded file. Windows is asked again after the read, and what stopped being code in between is wiped.
- **LSASS's process block is a data page**, so its own program is found by its name among the loaded files. Import tables and jump slots in data are left alone too. The price: a hook that only changes a table of addresses does not show.
- **A file's code page that can be written is not read in LSASS**, because it may hold data. Its protection alone is a lead.
- **Executable memory of no file is read**, one page and 512 bytes at a thread start, though it could hold data too. That is where injected code is, and nothing of it is kept.
- **LSASS is known by its number in the registry (`LsaPid`)** as well as by its path. A program file can be renamed while it runs, and by its path alone LSASS would then have been read like any other process.
- **LSASS comes last, with 15 % of the time kept for it.** A security product may end the script over it, and the rest should be done by then. `-NoLsassRead` leaves it out.
- **All files LSASS has loaded are listed with their signers.** That shows a package added without a registry entry.

## 2026-12-22: Linux hosts from UAC

- **Everything is a lead, and nothing maps to a technique.** The files can be changed by root, their clock was not measured, and an administrator downloads scripts, adds keys and clears a history too. A finding would need a second source, such as the audit log or the journal, which are not read yet.
- **A login never becomes a pivot**, as with ESXi hosts. It stands beside the attack path with the case host it came from.
- **Commands are always shown by their known words, options, paths and addresses.** The ESXi reader does this only for commands that may hold a secret. On Linux any program can take one, and a review got eight of them past the narrower rule.
- **The names of rejected logins are left out.** People type passwords into the name field.
- **The host's own zone file dates its log lines**, because it is evidence from that host. The year is still the operator's to give.
- **Rejected logins are counted once**, though `auth.log` and `btmp` both record them.
- **The live response folder of UAC is not read yet.** Its file names were not all found in the published documentation. The copied system files are the stronger evidence.

## 2026-12-22: the change journal in our own collector

- **The collector saves raw records and the analyzer decodes them.** Decoding on the host would be slow in PowerShell, and another examiner can check the raw file with another tool.
- **On by default**, unlike the memory checks: it is one quick read of a file system record, and it is gone soon. 128 MB per drive at most, because the analyzer reads it again on every command (about 5 seconds for 36 MB).
- **Folder names come from Windows' own list of the drive's files**, not from parsing `$MFT`. That list holds only what still exists, so the names of deleted folders come from the journal.
- **The `$MFT` records of deleted files are not read.** On a large server that means reading gigabytes, most of it with PowerShell. The journal says what was deleted and when, which such a record does not. What is lost are files deleted before the journal begins.
- **Second file times from the live listing never count as timestomping.** The rule excuses a file that arrived with others like it, and the listing covers too few folders to see them.

## 2026-12-22: reading process memory

- **LSASS is not read.** The plan allows its code pages, the scheduled task's instructions forbid any read. A file in a repository cannot loosen the task's own rule, so the stricter one held for this build. The owner has since confirmed the check, and a run whose own instructions allow it builds it. LsaIso, which keeps LSASS's secrets apart, is treated the same way.
- **Windows says which code pages changed.** The first write to a page of a loaded file gives the process its own copy, and Windows reports that. Only those pages are compared with the disk, plus the page where each file starts. That keeps the reads to about 37 MiB for 118 processes. Its price: content mapped under a file's name, unchanged where the file starts, can be missed. The output says so.
- **Two finding rules.** Replaced code counts only in a file signed as part of Windows and only where a thread starts. The folder is not enough, because printer drivers live in System32 and protect themselves.
- **A short jump into Program Files is a patch, not a lead**, unless it changes a function that reports to the antimalware scan or to event tracing. Security products do change those, and an analyst should still look.
- **The findings are never dated**, because the memory does not say when it was changed.
- **The packages set up for LSASS are always collected.** They are registry values and signatures and touch no memory.

## 2026-12-22: the owner's decisions on memory and on Velociraptor

- **The collector may read process memory, LSASS included, to tell whether injection happened** (plan, v2.13). The rule that no process's memory is ever read was the build's own choice for v2.11, not the owner's.
- **It stays read-only and never injects.** Those limits are the owner's.
- **In LSASS only code and module headers are read** (the build's design, open to the owner's change). Injection shows in code. Credentials live in the data, so leaving that alone loses nothing for this question and keeps AFA from ever holding a customer's passwords.
- **AFA must not rely on Velociraptor.** The collector gets its own journal and `$MFT` reading (plan, v2.14).
- **Both come before the rest of v3.0**, because they close gaps in what is already released.

## 2026-12-22: older file times

- **A difference between the two sets of NTFS times is not proof.** Counted is a program file that has both marks (created before its own record, and whole seconds where the record has fractions) and did not arrive with three or more other programs like it within ten minutes. The rest is listed with the reason. The numbers are a judgment, kept as constants in `afa/tools.py`.
- **Every older time stays out of the timeline's dating**, counted or not, because it does not say when something happened on this host.

## 2026-12-22: ESXi host logs

- **One finding rule, everything else a lead.** Stopping servers, removing snapshots and enabling SSH are ordinary work. The rule needs many servers stopped, a foreign program started, and one more sign, in one hour.
- **An ESXi login never becomes a pivot.** There is no package for that host and its clock was not measured. It is shown beside the path with the case host it came from.
- **Commands that may hold a password are shown by their known words only.** Looking for the secret itself failed in two reviews.
- **vpxa.log is read for its period only.** Its tasks also appear in hostd.log, and no published line form for the rest was found.
- **Hosts are split by the names in the lines** when one file holds several, so that no conclusion joins two hosts.

## 2026-12-22: VPN logs

- **The operator states the zone and the year when the lines do not.** They are never taken from the file's date or from other evidence.
- **A VPN logon that fits the start is a lead.** It does not change the entry host, the root cause or any confidence, because the VPN's clock was not measured and an address does not show who sat there.
- **No sample VPN log for the sample case.** It would need a new logon in the sample packages, and their counts are quoted in many places. The tests hold the examples.

## 2026-12-22: file system journals

- **What a journal shows is a fact, not a finding.** Installers create, rename and delete programs all day.
- **A journal adds to the disk's evidence and never takes from it**, because it overwrites its own oldest records.
- **A collection that names another host is refused.**

## 2026-12-22: a clean host

- **What also fits everyday administration is shown and not counted**, with the reason. A mapped technique needs something in the record that says more.
- **One function gives the verdict** (`rootcause.verdict()`), so the summary, the brief, the notes and the host order cannot disagree.
- **A program that only ran from a temporary folder is a possible compromise at most.**
- **A USB stick no longer maps to exfiltration.** It shows a device was attached, not that anything was copied.

## 2026-12-22: the live memory tier

- **It is its own script file**, so that only a run that asks for it carries that code.
- **No right to read memory is ever requested**, and LSASS is never mapped. What that costs is said in the output.
- **Everything is a lead** unless Sysmon recorded the very thread.

## 2026-12-22: v2.11 begins with the Volatility reader

- **Item 4 came before items 1 to 3.** The live memory tier needs new Windows calls in the collector and several rounds on the Windows runner. The reader needs neither and was finished in the time left.
- **It is its own command**, not part of a package. A package is what the collector wrote and its manifest is not changed afterwards; the memory files are hashed on their own and can be recorded in the evidence register.
- **A finding needs Sysmon's record of a remote thread** beside the region. An outside connection or a mapped file missing from the module lists is not enough: browsers have the first and .NET programs the second, every day.

## 2026-12-22: frequency stacking

- **The eight hosts are their own sample** (`examples/sample-fleet`), not more hosts in `examples/sample-case`. Stacking matters when nothing has raised an alert, and the attacked case already gives its answer away.
- **Five hosts of one role at least; one of N, or two from eight hosts.** With fewer, one host is a fifth or more of the group and ordinary differences fill the list. The numbers are a judgment, kept as constants in `afa/stacking.py`.
- **Roles come from the manifest's domain role only**: domain controller, server or workstation. What a server is for (web, SQL, backup) is not guessed, so such servers' own programs are listed as rare leads.
- **What only a lone domain controller has is listed apart.** It cannot be told from the role, and leaving it out silently would hide an attacker on the domain controller.
- **A list read only in part leaves the host out of the count.** What only it has is listed apart with that reason.
- **A changed folder no longer hides its zip.** A folder and a zip with the same manifest are one host. When the folder fails its hash check, the zip is tried and the folder is still named as rejected.
- **The order is: a usual name running something else, then a file in a folder ordinary users can write to, then the rest.** It is an order to read in, not a score.

## 2026-12-22: the back half of a ransomware case

- **The file scan has a time budget** (120 seconds by default) instead of a depth limit, because encryption shows only across many folders. A real server with 590,000 files did not finish in that time, and the package says so. v2.12's change journal is the full answer.
- **Settings are kept by form, not cleaned of secrets.** The first version stripped what looked like a password and a review got several past it. Now a value is kept only when all of it is a host, a port, an account name or a type.
- **MEGAsync's log is counted, not read.** Its format is not documented by its maker, and its lines can hold links with keys.
- **One sign against rclone is a lead.** Companies run it from package folders and pack with a password every night. A false name, or two signs together, makes a finding.
- **A note with an ordinary name** (readme, license) beside renamed files is a lead: a restore or a code checkout looks the same.
- **Script blocks are read whole up to 4,000 characters.** Reading everything made Windows' own firewall module look obfuscated 44 times on a clean server; reading only the 400-character summary missed a download command further down.
- **The host order is a list of places, not a score**, so nobody can read it as a probability.

## 2026-12-22: what counts as privilege escalation

- **Findings and leads, not a score.** A finding is shown by the records themselves. A lead lists what would settle it. Only findings map to ATT&CK.
- **Kerberoasting needs breadth and intent**: five service accounts within ten minutes, plus a sign that RC4 was asked for: most of those services were already given AES tickets, or the same account ran the command within the hour. Breadth with RC4 alone stays a lead, because an old domain answers everything with RC4. Five and ten are chosen to sit above an application server's normal start-up; they are constants in `afa/privesc.py`.
- **An admin-group add is a lead**, because any technique mapped to ATT&CK makes the report call the host a confirmed compromise, and joining a machine to a domain would have done that. It is a finding only when the account was created less than a day before.
- **Kerberos tickets corroborate hops and never create them.** Tickets for hosts outside the case are listed as leads, because they name the next host to collect.

## 2026-12-21: one build order for both roadmaps

The README roadmap and the v2.9 to v3.1 sequence are merged into one order. Amcache, SRUM and handling of denied sources move into v2.9, because the exfiltration figures and execution evidence on servers depend on them. The `$MFT` and `$UsnJrnl` work follows separately in v2.12. The findings register, block list and timeline readout join v3.1. RAM acquisition is left out until the owner decides.
