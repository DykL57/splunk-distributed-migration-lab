# GPO

Export the PowerShell logging GPO report and place it here:

```powershell
Get-GPOReport -Name "LAB - PowerShell Logging" -ReportType Html -Path .\powershell-logging.html
```
