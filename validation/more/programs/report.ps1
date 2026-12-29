# Lists the longest letters, as somebody might do it for a report.

$letters = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'letters') -File
$letters | Sort-Object Length -Descending | Select-Object -First 10 -Property Name, Length |
    Export-Csv -LiteralPath (Join-Path $PSScriptRoot 'report.csv') -NoTypeInformation
"$($letters.Count) letters"
