# Defender XDR's tables, as Microsoft Sentinel's own tests describe them

`tables/` holds 41 of the table schemas Microsoft keeps for testing the KQL in its Sentinel
content, byte for byte as Microsoft publishes them, under the MIT licence in `LICENSE`
beside it, in
[Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel/tree/ff2c079ec4c52c451db7b8bdb15f0066f7e4663a/.script/tests/KqlvalidationsTests/CustomTables)
(commit `ff2c079e`). They are the Defender XDR advanced hunting tables that folder has: every
table a custom detection usually reads (the Device, Email, Identity and cloud app tables,
URL clicks, alerts and sign-ins). Microsoft's Defender documentation is not published in a
form a program can read, so this is the closest source that is.

They are not shipped as they are. They describe the tables as Log Analytics holds them, so
`scripts/defender_tables.py` (`just defender-tables`) drops the columns Log Analytics adds to
every table, settles the spelling of types and of one column, saying why each change is
made, and writes the result into the package as
`microsoft/detections/defender-tables.json`, with Microsoft's notice in its `$comment`. A
test checks the file shipped is what the script makes of these. To take newer schemas from
Microsoft, replace the files here from one commit, say which in this note and the script,
and run `just defender-tables`.
