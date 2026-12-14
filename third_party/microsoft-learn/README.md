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
