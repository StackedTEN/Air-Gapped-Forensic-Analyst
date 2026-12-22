# Decisions

Newest entry first.

## 2026-12-22: what counts as privilege escalation

- **Findings and leads, not a score.** A finding is shown by the records themselves. A lead lists what would settle it. Only findings map to ATT&CK.
- **Kerberoasting needs breadth and intent**: five service accounts within ten minutes, plus proof that RC4 was asked for (the same service is given AES at other times) or the command. Breadth with RC4 alone stays a lead, because an old domain answers everything with RC4. Five and ten are chosen to sit above an application server's normal start-up; they are constants in `afa/privesc.py`.
- **An admin-group add is reported as a fact**, with the question of approval left to the customer.
- **Kerberos tickets corroborate hops and never create them.** Tickets for hosts outside the case are listed as leads, because they name the next host to collect.

## 2026-12-21: one build order for both roadmaps

The README roadmap and the v2.9 to v3.1 sequence are merged into one order. Amcache, SRUM and handling of denied sources move into v2.9, because the exfiltration figures and execution evidence on servers depend on them. The `$MFT` and `$UsnJrnl` work follows separately in v2.12. The findings register, block list and timeline readout join v3.1. RAM acquisition is left out until the owner decides.
