# ESXi: open SSH for one hour, and close it again

For: the VMware administrator. Time: 5 minutes before and 5 minutes after, for each host.

Our collector reads an ESXi host over SSH. It only shows lists and copies logs. It copies no file to the host and changes no setting. SSH is switched off on most hosts, and that is right. We never switch it on ourselves. If you would rather leave it off, make a support bundle instead: see "ESXi hosts: save the logs, do not restart".

> Do not restart the host for this. A restart can erase its logs.

## Before

1. **Write down how it is now**: whether SSH runs, and its startup policy. That is what it goes back to.
2. **Tell your security team** the host, the time and the address we come from. Attackers switch SSH on too.
3. **Switch it on.** In the vSphere Client: the host, Configure, System, Services, SSH, Start. Without vCenter, on the host's own web page: Manage, Services, `TSM-SSH`, Start.
4. **Leave the startup policy at "Start and stop manually".** Then SSH does not come back by itself after a restart.
5. **Lockdown mode:** if the host is in lockdown mode, tell us and leave it on. We then take the support bundle.
6. **Look at the host's fingerprint on its own screen**, not over the network: press F2, sign in, View Support Information. Read it to us by phone, and say of which kind of key it is (RSA, for example): `ssh` may show the one of another kind first. We compare it before we type a password.
7. Give us an account that may use the host's shell, by phone and not by mail. A new password, only for this, is best.

## After

1. **Switch it off** as soon as we say we are done: the same place, Stop. Do not wait for the evening.
2. **Look again whether SSH shows as stopped**, and whether the startup policy is what you wrote down.
3. **Change the password** that we used, or remove the account.
4. Write down both times and send them to us. The host records that SSH was switched on, and we have to be able to tell your click from an attacker's.

## Do not

- Do not leave SSH on for the case that we need it again. Ask us, and open it again.
- Do not switch it on for all hosts at once. One after the other is enough.
- Do not put our account into a group that stays.
