# Windows Endpoint Security Monitoring & Incident Triage Lab

## Project Overview
Configured endpoint telemetry on a Windows host using **Windows Security Auditing** and **Sysmon** (tuned with the SwiftOnSecurity configuration) to detect, investigate, and document common authentication and account-tampering activity relevant to a Tier 1 (L1) SOC Analyst workflow.

## Environment & Tooling
* **OS:** Windows 10/11
* **Telemetry Sources:** Windows Security Event Log (`Security.evtx`), Sysmon (`Microsoft-Windows-Sysmon/Operational`)
* **Configuration:** Local Audit Policies (`auditpol`), Account Lockout Policy (`net accounts`), SwiftOnSecurity Sysmon XML config

---

## Detection & Investigation Scenarios

### 1. Successful Local Logon (`Event ID 4624`)
* **Simulation:** Authenticated locally via `runas` using a dedicated test account (`soc_test`).
* **Key Fields Analyzed:**
  * `New Logon > Account Name`: `soc_test`
  * `Logon Type`: `2` (Interactive local logon)
  * `Process Name`: `C:\Windows\System32\svchost.exe` / `consent.exe`
* **L1 Triage Decision:** **Baseline / Benign.** Expected interactive logon during authorized testing. In production, I would verify the logon time, source workstation, and whether `Logon Type 3` (Network) or `Logon Type 10` (RDP) occurred from an unexpected IP.
* ![Event ID 4624](images/4624.png)

### 2. Failed Logon Attempts (`Event ID 4625`)
* **Simulation:** Executed multiple failed authentication attempts against `soc_test`.
* **Key Fields Analyzed:**
  * `Account For Which Logon Failed`: `soc_test`
  * `Failure Reason`: Unknown user name or bad password
  * `Sub Status`: `0xc000006a` (Confirms the username exists, but the password was incorrect)
* **L1 Triage Decision:** **Monitor / Correlate.** A single `4625` event is typically user typo noise. Multiple `4625` events in a short window—especially across multiple accounts (`0xc0000064`) or followed by a `4624` success—indicate brute-force or password-spraying activity requiring escalation.
* ![Event ID 4625](images/4625.png)

### 3. Account Lockout Detection (`Event ID 4740`)
* **Simulation:** Triggered the configured threshold of 3 consecutive failed logons on `soc_test`.
* **Key Fields Analyzed:**
  * `Account That Was Locked Out`: `soc_test`
  * `Caller Computer Name`: Local workstation hostname
* **L1 Triage Decision:** **Investigate Source Host.** Checked `Caller Computer Name` to pinpoint where the failed attempts originated. In an enterprise environment, I would check if the source host is running a misconfigured service/script with cached credentials before escalating as a brute-force attack.
* ![Event ID 4740](images/4740.png)

### 4. Unauthorized Local Account Creation (`Event ID 4720` & `Sysmon Event ID 1`)
* **Simulation:** Created a new local user (`soc_test`) via Command Prompt (`net user soc_test ... /add`).
* **Key Fields Analyzed:**
  * `Subject > Account Name`: Admin account that executed the creation
  * `New Account > Account Name`: `soc_test`
  * `Sysmon Event ID 1 (Process Tree)`: Captured the two-step execution chain where `cmd.exe` spawned `net.exe`, which in turn spawned child process `net1.exe` to perform the actual account modification (`net user soc_test P@ssw0rd123! /add`).
* **L1 Triage Decision:** **True Positive / Escalate to L2.** Local user creation via CLI (`net.exe` / `net1.exe`) outside an approved IT change ticket is a high-signal persistence indicator (MITRE ATT&CK `T1136.001`). Immediate action: verify change authorization, disable the account if unauthorized, and review parent processes.
* [Event ID 4720](images/4720.png)
* [Sysmon Event ID 1 — Parent (`cmd.exe` -> `net.exe`)](images/sysmon1_net.png)
* [Sysmon Event ID 1 — Child (`net.exe` -> `net1.exe`)](images/sysmon1_net1.png)

### 5. Local User Account Deletion (`Event ID 4726` & `Sysmon Event ID 1`)
* **Simulation:** Removed the temporary test account via Command Prompt (`net user soc_test /delete`) during post-test cleanup.
* **Key Fields Analyzed:**
  * `Subject > Account Name`: Admin account that deleted the user
  * `Target Account > Account Name`: `soc_test`
  * `Sysmon Event ID 1 (CommandLine)`: `net user soc_test /delete`
* **L1 Triage Decision:** **Verify Change Ticket / Check for Defense Evasion.** While account deletion is routine during IT offboarding, attackers also delete rogue accounts after completing objectives to cover their tracks (MITRE ATT&CK `T1070` / `T1531`). In production, I would correlate `4726` with earlier `4720` (creation) or `4732` (admin group addition) events and verify IT authorization.
* ![Event ID 4726](images/4726.png)

## Key Takeaways
* Combining native Windows Security logs (`4720`) with **Sysmon Event ID 1** bridges the visibility gap by exposing the exact parent-child process tree (`cmd.exe` -> `net.exe` -> `net1.exe`) and command-line arguments behind an alert.
* Inspecting hex `Sub Status` codes (`0xc000006a` vs. `0xc0000064`) allows faster differentiation between user typos, brute-force attempts, and user enumeration.
