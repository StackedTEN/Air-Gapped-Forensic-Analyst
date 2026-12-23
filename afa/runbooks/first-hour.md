# The first hour: what to do and what to leave alone

For: everyone who can touch a server, and whoever decides about shutting things down. Time: 10 minutes to read.

Two things matter now: the attacker must not get further, and the traces must survive. Most traces are lost by well-meant repairs in the first hours, not by the attacker.

## Do this

1. **Agree on another way to talk.** Use phones, or a chat or mail system that does not depend on your own accounts. Attackers read the mail of the people who are looking for them.
2. **Cut the network, not the power.** Pull the cable, move the port to an empty VLAN, or use "isolate" in your security product. When many systems are hit, take the network offline at the switch.
3. **Disconnect your backups** from the network, if they are not already. Do not restore anything yet.
4. **Write down everything you do**, with the time and your name. Also what you already did before reading this.
5. **Say what must never be touched**, such as medical devices or a plant's control system. We leave those out completely.
6. **Tell us before you act on many machines at once.** If a part of the attacker's access is cut early, he notices and changes his way in. Accounts, addresses and machines are best closed together.

## Do not do this

- **Do not restart or shut down a machine**, unless files are being encrypted right now and you cannot get it off the network. What is in memory is gone when the power is: running programs, open connections, sometimes the key.
- **Never restart an ESXi host.** Its logs can live in memory only. See the runbook for ESXi hosts.
- **Do not delete** suspicious files, accounts or scheduled tasks, and do not let a cleaning tool do it. Take a note of them and leave them.
- **Do not reinstall or restore** a server before we have its data.
- **Do not log on to a suspicious machine with a domain administrator's account.** Its password can be stolen there.
- **Do not upload files to public scanning websites.** The attacker can look there, and so can everyone else.
- **Do not write to the attacker**, and do not open links in a ransom note.

## Tell us

- What was noticed first, when (with your time zone), and by whom.
- Which machines are hit, and which ones you cannot work without.
- What was already restarted, restored, cleaned or reset, and when.

> If something is being encrypted at this moment and you cannot disconnect it, switch it off. Losing the memory of one machine is better than losing the files of all of them. Do not do this with an ESXi host before you have spoken to us.
