# Suspicious Sign-in Triage with KQL

**Environment:** Azure Data Explorer · **Level:** Tier 1 SOC · **Data:** Synthetic

## Scenario

An alert flagged several failed sign-ins in a short period. I wanted to find out whether the failures came from one source and involved multiple accounts, then check for any successful sign-in from the same IP.

## 1. Group sign-ins by source IP

Paste the full block into [Azure Data Explorer](https://dataexplorer.azure.com/) and select **Run**. The sample logs are included in the query.

```kusto
let SignInLab = datatable(TimeGenerated:datetime, User:string, SrcIP:string, Result:string) [
    datetime(2026-12-11 10:00:00), "a.clark", "198.51.100.24", "Failure",
    datetime(2026-12-11 10:01:00), "l.morgan", "198.51.100.24", "Failure",
    datetime(2026-12-11 10:02:00), "g.harris", "198.51.100.24", "Failure",
    datetime(2026-12-11 10:03:00), "l.morgan", "198.51.100.24", "Success",
    datetime(2026-12-11 10:04:00), "p.wood", "203.0.113.17", "Failure",
    datetime(2026-12-11 10:05:00), "p.wood", "203.0.113.17", "Success"
];
SignInLab
| summarize Failures = countif(Result == "Failure"),
            Successes = countif(Result == "Success"),
            FailedAccounts = dcountif(User, Result == "Failure") by SrcIP
| sort by Failures desc
```

| Source IP | Failures | Successes | Accounts with failed sign-ins |
| --- | ---: | ---: | ---: |
| `198.51.100.24` | 3 | 1 | 3 |
| `203.0.113.17` | 1 | 1 | 1 |

Three failures could come from one account. I used [`dcountif()`](https://learn.microsoft.com/en-us/kusto/query/dcountif-aggregation-function?view=azure-data-explorer), a distinct-count estimate with a condition, to distinguish the number of affected accounts from the number of attempts. The raw events confirm the exact counts in this sample.

## 2. Reconstruct the sign-in timeline

Keep the `let` statement and replace the query below it with:

```kusto
SignInLab
| where SrcIP == "198.51.100.24"
| sort by TimeGenerated asc
```

From **10:00 to 10:02 UTC**, three different accounts had failed sign-ins from the same IP. At **10:03 UTC**, `l.morgan`, one of those accounts, signed in successfully from that IP. The pattern is consistent with possible password spraying, but the logs do not show which passwords were tried or who signed in.

## Tier 2 handoff

> I observed three failed sign-ins across three accounts from 198.51.100.24, followed by a successful sign-in to l.morgan at 10:03 UTC. I would escalate because the pattern suggests possible password spraying, although it does not confirm that the successful sign-in was unauthorised. I would check the MFA outcome and whether the device was familiar to the user, then review activity after the sign-in.
