# Active Directory + Splunk SOC Home Lab

A self-built Active Directory environment with centralized logging in Splunk, used to simulate and detect a real brute-force attack against RDP.

Built on VMware Workstation, adapting Bertram Carlsen's [Active Directory Home Lab](https://bertramcarlsen.github.io/posts/active-directory-home-lab-part-1/) series (written for VirtualBox) to VMware's networking and tooling.

## Environment

| VM | Role | OS | IP |
|---|---|---|---|
| ADDC01 | Domain Controller | Windows Server | 192.168.139.10 |
| Company-PC | Domain-joined client | Windows 11 | 192.168.139.30 |
| Splunk | SIEM + log collector | Ubuntu Server | 192.168.139.20 |
| Kali | Attacker | Kali Linux | 192.168.139.40 |

All four VMs run on a single VMware NAT subnet (`192.168.139.0/24`), with static IPs and DNS configured so Windows 11 resolves the domain through the DC.

**Stack:** Active Directory Domain Services, Splunk Enterprise, Splunk Universal Forwarder, Sysmon, Crowbar.

## What I Built

- Stood up a Windows Server Domain Controller (`lab.local`), with `IT` and `HR` OUs and domain user accounts (`jsmith`, `bsmith`).
- Joined a Windows 11 client to the domain, with DNS pointed at the DC.
- Installed Splunk Enterprise on Ubuntu Server as the central log collector.
- Deployed the Splunk Universal Forwarder and Sysmon on both Windows machines, forwarding Security, Application, System and Sysmon events into a dedicated `endpoint` index.
- Enabled RDP on the Windows 11 client and simulated a credential brute-force attack from Kali using Crowbar.
- Investigated the attack in Splunk and confirmed the full chain: failed logon attempts → successful compromise → attacker attribution.

## Active Directory Structure

Domain `lab.local`, with user accounts organized into department-based OUs.

![Active Directory Users and Computers showing lab.local OU structure](screenshots/ad-ous.png)

The Domain Controller runs AD DS and DNS as installed server roles.

![Server Manager dashboard showing AD DS, DNS, and File and Storage Services roles](screenshots/ad-ds-dashboard.png)

## The Attack

From Kali, using [Crowbar](https://github.com/galkan/crowbar) with a trimmed `rockyou.txt` wordlist against the Windows 11 client's RDP service:

```bash
crowbar -b rdp -u jsmith -C passwords.txt -s 192.168.139.30/32
```

![Crowbar RDP brute-force success](screenshots/crowbar-success.png)

Crowbar found the correct credentials (`jsmith:Win@123`) on this run.

## The Detection

Searching the `endpoint` index in Splunk for the attack window surfaces a clear brute-force pattern: a burst of failed logons (**Event ID 4625**) immediately followed by a successful one (**4624**), then a logoff (**4634**) — all within the same second.

```
index=endpoint host=windows-11-victim (EventCode=4624 OR EventCode=4625)
```

![Splunk search showing 4625 -> 4624 -> 4634 sequence](screenshots/splunk-4624-4625-detection.png)

Expanding the successful `4624` event confirms the account and attack source:

- **Account Name:** `jsmith`
- **Logon Type:** 3 (Network) — this is expected rather than Type 10 (RemoteInteractive), since RDP's Network Level Authentication validates credentials over a Type 3 logon *before* the interactive session is created. Crowbar only needs the credential check to succeed, so it disconnects immediately, which is why no separate Type 10 event appears here.
- **Authentication Package:** NTLM v2
- **Workstation Name:** `kali`
- **Source Network Address:** `192.168.139.40` (the attacker's IP)

![Expanded 4624 event detail](screenshots/splunk-4624-full.png)

This correlates the attack end-to-end: same source IP across every failed attempt and the final success, against one target account, over a short time window.

## Challenges and Fixes

A few real issues came up adapting a VirtualBox-based guide to VMware, which ended up being good troubleshooting practice in their own right:

- **VirtualBox-specific steps don't apply to VMware** — Guest Additions, shared folders, and NAT Network configuration all needed VMware equivalents (host-only networking via VMnet, VMware Shared Folders).
- **AD DS promotion failed on prerequisites** — the built-in `Administrator` account had no password set, which blocks domain creation since that account becomes the domain Administrator. Fixed with `net user administrator <password>`.
- **Forwarder sent nothing to Splunk** — after switching all VMs to static IPs, the Universal Forwarder's `outputs.conf` still pointed at Ubuntu's old DHCP address, and `inputs.conf` was set to `index=main` instead of `index=endpoint`. Diagnosed via `Test-NetConnection` and `index=endpoint | stats count by host` returning nothing for the Windows 11 host, then corrected both config files.

## What I'd Do Next

- Build a saved search / alert for "5+ failed logons (4625) followed by a success (4624) from the same source within 5 minutes" as a reusable brute-force detection.
- Enable account lockout policy in AD to see how it changes the attack's log footprint.
- Test whether forcing Restricted Admin Mode or disabling NLA changes which logon type appears, to capture a Type 10 event as well.
- Add a correlation search joining the Sysmon process creation events on Windows 11 to the logon events, to see what the attacker account did after compromise.

## Credit

Lab structure and attack walkthrough adapted from [Bertram Carlsen's Active Directory Home Lab series](https://bertramcarlsen.github.io/posts/active-directory-home-lab-part-1/).