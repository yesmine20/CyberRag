title: OpenSSH 8.8 release notes - CVE-2021-41617
source_url: https://www.openssh.org/txt/release-8.8
source_type: upstream_release
retrieved: 2026-12-10
version: OpenSSH 8.8 (2021-09-26)
vendor: OpenBSD
product: OpenSSH
component: sshd
affected_versions: OpenSSH 6.2 through 8.7 under the configurations described in the release notes
remediation_scope: upstream_project
scope_label: OpenSSH
cve_id: CVE-2021-41617
fixed_version: OpenSSH 8.8
---
## Security fix
CVE: CVE-2021-41617
OpenSSH release notes: sshd in OpenSSH 6.2 through 8.7 failed to correctly initialize supplemental groups when executing an AuthorizedKeysCommand or AuthorizedPrincipalsCommand if the corresponding *User directive ran as a different user.
Remediations:
- upstream_fix; s'applique à OpenSSH (serveur sshd): le correctif de cette vulnérabilité est inclus dans OpenSSH 8.8, publiée le 2021-09-26.
