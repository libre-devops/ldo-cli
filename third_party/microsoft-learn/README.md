# Defender XDR's tables, as Microsoft's advanced hunting reference lists them

`advanced-hunting-tables.json` holds the name and type of every column of every table in
Microsoft's
[advanced hunting schema reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables):
66 tables, read on 2026-12-14 (the file says when, in `read`). It holds names and types
only, as each table's page writes them, and none of the pages' own text.

It is not shipped as it is. The pages are written by hand, so `scripts/defender_tables.py`
(`just defender-tables`) settles the spelling of types, saying why each change is made, and
writes the result into the package as `microsoft/detections/defender-tables.json`. A test
checks the file shipped is what the script makes of this one.

To take the reference as it is now, run `just defender-tables --read`. That reads the index
and each table's page from Microsoft Learn, which answers with a page's markdown when asked
for it, and stops at a row it cannot read: none is passed over. Read the difference it makes
before committing it, since Microsoft changes these pages often.

## Why this reference

The tables were first taken from the schemas Microsoft keeps for testing Sentinel's KQL.
Those describe the copy of each table that a Log Analytics workspace keeps, which is not
Defender's own: a workspace adds columns (`MachineGroup` on the Device tables, with
`TimeGenerated`, `TenantId` and the like), and holds as `dynamic` some JSON that Defender
holds as text. A custom detection runs on Defender's copy, so its reference is the one to
test a rule against.

## Where Microsoft's two references disagree

Microsoft's reference for the workspace's copy, Azure Monitor's
([CloudAppEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/cloudappevents),
for one), spells a few columns differently: `ISP` where this one writes `Isp`. Kusto tells
the two apart, and nothing but a tenant can say which Defender has, so the script gives a
table both spellings (`ALSO_SPELT`, which lists each). After `--read`, compare a new or
changed table with its page there, and add or take out a pair as the pages say.

The surest check is a tenant. `TABLE | getschema` in advanced hunting gives a table's real
columns and types: where it disagrees with what is here, the tenant is right, and the pair,
or the type, wants settling in the script.

# Microsoft Sentinel's tables, as Azure Monitor's reference lists them

`sentinel-tables.json` holds the name and type of every column of the tables a Sentinel
workspace keeps that Sentinel's analytics and agents read most: its own (SecurityIncident,
SecurityAlert, SentinelHealth, BehaviorAnalytics, IdentityInfo, ThreatIntelIndicators,
Watchlist) and the Entra ID, Microsoft 365 and Azure logs (SigninLogs,
AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AuditLogs, OfficeActivity,
AzureActivity, Usage), and Defender XDR's tables as its connector writes them into a
workspace (the Device, Email, Alert, Identity event tables, CloudAppEvents and
UrlClickEvents), whose pages list `TimeGenerated` and no `Timestamp`. 35 tables, each from its
page in Microsoft's
[Azure Monitor Logs reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index),
read on 2026-12-20 (the file says when, in `read`, and the day each page was last changed, in
`updated`). It holds names and types only, none of the pages' own text.

`scripts/sentinel_tables.py` (`just sentinel-tables`) writes it into the package as
`microsoft/detections/sentinel-tables.json`, and a test checks the file shipped is what the
script makes of this one. `just sentinel-tables --read` reads the pages again; the tables it
reads are the script's `TABLES`. Read the difference before committing it.

These are the workspace's tables, kept apart from Defender's: a table both have has other
columns in each (`AccountUPN` in IdentityInfo here, `AccountUpn` in Defender's; and
`TimeGenerated` here where Defender's Device and Email tables have `Timestamp`). Defender's
[advanced hunting page for Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender)
(updated 2026-12-05) says a Defender table streamed to Log Analytics can have a `Timestamp`
that differs from its `TimeGenerated`, so the two references disagree; the tables here are
as Azure Monitor's pages list them, and a test that needs `Timestamp` in a workspace table
gives the table again in a tables file of its own. Every page lists the columns a
workspace adds (`TimeGenerated`, `Type`, `_BilledSize`, `_IsBillable`), but four leave out
`TenantId` (AuditLogs, SecurityAlert, SigninLogs, Usage) and most leave out `_ResourceId` and
`_SubscriptionId`. Nothing is added by hand: a query that needs one of those in a test gives
the table again, with the column, in a tables file of its own.

## Licence

Every page names its source as `github.com/MicrosoftDocs/azure-monitor-docs`, which answered
404 on 2026-12-20, so its licence could not be read there. Microsoft's public documentation
repositories, such as [MicrosoftDocs/azure-docs](https://github.com/MicrosoftDocs/azure-docs),
are CC BY 4.0; Microsoft Learn's own terms are its
[terms of use](https://learn.microsoft.com/en-us/legal/termsofuse). Only the names and types
of columns, facts about Microsoft's service, are taken. The MIT-licensed Azure-Sentinel
repository's KQL validation schemas (`.script/tests/KqlvalidationsTests/CustomTables`) were
looked at first and hold 6 of the 14 (not SecurityIncident, SecurityAlert, SigninLogs,
AADNonInteractiveUserSignInLogs, AuditLogs, OfficeActivity, AzureActivity or
BehaviorAnalytics), so they could not be the source.
