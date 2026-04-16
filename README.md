# Active Directory Monitoring - Open Source Guided Tool

A portable, menu-driven PowerShell tool for Active Directory monitoring, threat hunting, and reporting.

This project is designed for common AD environments and aims to be defensive and practical for day-to-day security reviews. It provides a guided console experience, on-screen reporting, and report export to `C:\AD_Monitoring_Report`.

## Features

- Polished startup banner
- Numbered main menu
- Guided workflow
  1. Main menu
  2. Display module coverage
  3. Choose scan window
  4. Choose schedule option
  5. If scheduled, collect date and time there
- Module coverage screens before execution
- On-screen executive report
- On-screen detailed findings
- TXT summary report
- CSV findings report
- Defensive error handling for:
  - empty event logs
  - missing modules
  - partial access to domain controllers
  - missing audit coverage
  - single-object event results

## Monitoring Modules

### 1. Kerberos / Authentication
Checks:
- Kerberos TGT activity
- Service ticket activity
- RC4 encryption indicators
- Failed pre-authentication
- Password spray indicators

### 2. Privileged Group Changes
Checks:
- Domain Admins changes
- Enterprise Admins changes
- Administrators and operator groups
- Privileged membership activity

### 3. DCSync
Checks:
- Replication rights usage
- Replication permission changes
- DCSync-related indicators

### 4. Kerberoasting
Checks:
- Excessive service ticket requests
- Service account exposure
- Encryption weakness indicators

### 5. LDAP
Checks:
- Large LDAP queries
- Sensitive attribute queries
- Unsigned LDAP bind activity
- LDAP performance issues

### 6. GPO / SYSVOL
Checks:
- GPO create, modify, and delete events
- SYSVOL changes
- Suspicious file patterns in SYSVOL

### 7. Run All Modules
Runs all monitoring modules in sequence and produces a combined executive report.

## Requirements

- Windows with PowerShell 5.1
- Access to Active Directory environment
- Administrative privileges recommended
- Remote event log access to domain controllers recommended
- Optional modules:
  - `ActiveDirectory`
  - `GroupPolicy`

The script can still run with reduced functionality if one or more optional modules are unavailable.

## Output

Reports are saved to:

```text
C:\AD_Monitoring_Report\AD_Monitoring_Summary.txt
C:\AD_Monitoring_Report\AD_Monitoring_Findings.csv
```

The script also shows:
- executive summary on screen
- detailed findings table on screen

## Script

Main script file:

```text
AD_Monitoring_Guided_GitHub.ps1
```

## Usage

Run from PowerShell:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\AD_Monitoring_Guided_GitHub.ps1
```

## Guided Flow

When you start the script, the user experience is:

1. Startup banner is displayed
2. Environment capability check runs
3. Main menu is shown
4. User selects a monitoring module
5. Module coverage screen is displayed
6. User selects the scan window
7. User selects a schedule option
8. If scheduling is selected, the script collects the date and time
9. The scan runs
10. Executive report is displayed
11. Detailed findings are displayed
12. TXT and CSV reports are saved

## Scheduling

Supported scheduling options:
- No schedule
- Daily
- Weekly
- Monthly

When a schedule is selected, the script prompts for the required timing information during the guided workflow.

## Design Goals

This project is intended to be:

- portable across common AD platforms
- easy to use for administrators and defenders
- safe in mixed environments
- resilient when some logs, features, or modules are unavailable

The script is written to warn and continue where possible instead of failing the full run.

## Example Findings

Examples of findings the tool can report:
- RC4 Kerberos ticket activity
- possible password spraying
- privileged group membership changes
- possible DCSync indicators
- service account exposure
- large LDAP queries
- GPO or SYSVOL changes
- suspicious files in SYSVOL

## Notes

- Some detections depend on audit policy and event coverage in the environment.
- If specific event IDs are not available, the script will report that coverage may be limited instead of stopping.
- For best results, ensure advanced auditing is configured on domain controllers.

## Repository Suggestions

Suggested repository structure:

```text
.
├── AD_Monitoring_Guided_GitHub.ps1
├── README.md
└── LICENSE
```

## License

Choose the license that fits your project goals, such as:
- MIT
- Apache-2.0
- GPL-3.0

## Contributing

Suggested contribution areas:
- additional AD detections
- better event XML parsing
- HTML reporting
- SIEM export formats
- unit and integration testing
- broader compatibility testing across Windows Server versions

## Disclaimer

This tool is provided as-is. Review detections and recommendations before using results for operational or incident response decisions in production environments.
