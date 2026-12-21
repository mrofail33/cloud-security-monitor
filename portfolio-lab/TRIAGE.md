# Incident worksheet | controlled replay

Ten fictional Windows Security records, one simulated domain controller, UTC. LDAP uses an in-memory AD 2012 R2 schema mock. The two group SIDs are planted in a local inventory. This exercise makes no network connections.

| Records | Observation | Disposition and next evidence |
| --- | --- | --- |
| 1–6 | Five failed sign-ins followed by a success for the same host and domain account in 150 seconds. Two correlated alerts. | Escalate as one investigation. Check logon type, originating device and the user's confirmation before deciding whether this was expected. The fixture lacks those details. |
| 7 | Group target resolves to Domain Admins. Member identified by SID. | Escalate separately. Request the change ticket, actor and member identity. No link to the first case is established. |
| 8, 10 | Known ordinary group addition and a separate successful logon. | Expected negative controls. The narrow rules did not fire. |
| 9 | Unmapped group. | Pending directory review. Refresh the inventory before classification. |

Close a case only after recording an owner, authorization evidence and a reason. Preserve the original export with restricted access. Never commit workplace logs. A match cannot establish compromise.

## Scope

The parser handles the five specified event IDs in Windows XML, not binary EVTX. It accepts one export per host log generation. The fixture identifies privileges by a mock inventory, excludes nested memberships and uses host-local time windows. Unknown groups are queued. For real deployment, supply a reviewed directory snapshot, resolve nested groups, account for log rotations and clock skew, and validate against authorized exports. No live AD or SIEM was used.
