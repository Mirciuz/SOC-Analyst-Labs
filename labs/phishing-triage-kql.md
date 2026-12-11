# Phishing Triage with KQL

**Environment:** Azure Data Explorer · **Level:** Tier 1 SOC · **Data:** Synthetic

## Scenario

An employee reported an email titled “Benefits update” (message ID `M-1042`). I used email and click logs to determine who received it and whether anyone clicked the link. I then reviewed a simulated sign-in event for the user with a recorded click.

## Reproduce the investigation

Paste this query into [Azure Data Explorer](https://dataexplorer.azure.com/) and select **Run**. The sample data is included in the query; no email or identity connector is needed.

```kusto
let EmailLab = datatable(MessageId:string, Recipient:string, Subject:string) [
    "M-1042", "a.smith",  "Benefits update",
    "M-1042", "l.taylor", "Benefits update",
    "M-1042", "p.brown",  "Benefits update",
    "M-1043", "g.wilson", "Team lunch"
];
let ClickLab = datatable(MessageId:string, Recipient:string, ClickTime:datetime, Destination:string) [
    "M-1042", "l.taylor", datetime(2026-12-11 11:07:00), "benefits-review.example",
    "M-1043", "g.wilson", datetime(2026-12-11 11:08:00), "lunch.example"
];
EmailLab
| where MessageId == "M-1042"
| join kind=leftouter (ClickLab) on MessageId, Recipient
| project MessageId, Recipient, Subject, ClickTime, Destination
```

I matched on both message ID and recipient so one click would not be attributed to everyone who received the message. The [left outer join](https://learn.microsoft.com/en-us/kusto/query/join-leftouter?view=azure-data-explorer) keeps recipients even if the available logs contain no matching click.

## Findings

| Recipient | Recorded click (UTC) | Destination |
| --- | --- | --- |
| `a.smith` | None in the available logs | |
| `l.taylor` | 11:07 | `benefits-review.example` |
| `p.brown` | None in the available logs | |

**Follow-up evidence:** In the scenario, a separate sign-in log showed a successful login to `l.taylor` at **11:12 UTC** from a previously unseen device. That sign-in is not part of the email-and-click query above.

## Tier 2 handoff

> Three users received M-1042, and l.taylor was the only recipient with a recorded click, at 11:07 UTC. I would escalate because the same account signed in from a previously unseen device five minutes later, although we have not confirmed credential submission or compromise. I would contact the user through a trusted channel to verify whether they entered credentials and whether they recognise the 11:12 sign-in.
