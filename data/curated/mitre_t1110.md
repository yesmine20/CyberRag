title: Brute Force (T1110)
source_url: https://attack.mitre.org/techniques/T1110
source_type: mitre_attack
retrieved: 2026-10-25
version: ATT&CK Enterprise v20.0, T1110 object v2.8, modified 2026-05-12
---
## Description
T1110 Brute Force. Tactic: credential-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.

Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may systematically guess the password using a repetitive or iterative mechanism. Brute forcing passwords can take place via interaction with a service that will check the validity of those credentials or offline against previously acquired credential data, such as password hashes.

Brute forcing credentials may take place at various points during a breach. For example, adversaries may attempt to brute force access to Valid Accounts within a victim environment leveraging knowledge gathered from other post-compromise behaviors such as OS Credential Dumping, Account Discovery, or Password Policy Discovery. Adversaries may also combine brute forcing activity with behaviors such as External Remote Services as part of Initial Access. 

If an adversary guesses the correct password but fails to login to a compromised account due to location-based conditional access policies, they may change their infrastructure until they match the victim’s location and therefore bypass those policies.

## Mitigations
- M1018 User Account Management: Proactively reset accounts that are known to be part of breached credentials either immediately, or after detecting bruteforce attempts.
- M1027 Password Policies: Refer to NIST guidelines when creating password policies.
- M1032 Multi-factor Authentication: Use multi-factor authentication. Where possible, also enable multi-factor authentication on externally facing services.
- M1036 Account Use Policies: Set account lockout policies after a certain number of failed login attempts to prevent passwords from being guessed. Too strict a policy may create a denial of service condition and render environments un-usable, with all accounts used in the brute force being locked-out. Use conditional access policies to block logins from non-compliant devices or from outside defined organization IP ranges. Consider blocking risky authentication requests, such as those originating from anonymizing services/proxies.

## Detection
Detection strategy DET0463: Brute Force Authentication Failures with Multi-Platform Log Correlation
- [Windows] High volume of failed logon attempts followed by a successful one from a suspicious user, host, or timeframe. Log sources: WinEventLog:Security (EventCode=4776, 4625).
- [Linux] Multiple authentication failures for valid or invalid users followed by success from same IP/user. Log sources: auditd:USER_LOGIN (USER_AUTH).
- [Identity Provider] Password spraying or brute force attempts across user pool within short time intervals. Log sources: azure:signinlogs (Sign-in logs).
- [macOS] Multiple failed authentications in unified logs (e.g., loginwindow or sshd). Log sources: macos:unifiedlog (auth).
- [SaaS] Excessive login attempts followed by success from SaaS apps like O365, Dropbox, etc. Log sources: m365:unified (Sign-in logs).
