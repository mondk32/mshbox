# Security policy

## Status: alpha, unaudited

mshbox is **alpha software and has not been audited** by anyone. It has been verified on real Windows 11 only
(selftest 9/9 on 0.1.0a3, builds 26200 and 26300, one non-admin user); parallel ACL grants, junction refusal and the
job UI restrictions are not yet exercised on real Windows, and other Windows versions are untested (see "Verification
status" in the README). It is a
damage-control tool for commands written by an LLM on your own machine. It is **not** a security boundary
against malware or a determined attacker. Do not rely on it to contain hostile code.

## Reporting a vulnerability or bypass

Please report privately first:

* Use GitHub's "Report a vulnerability" (Security tab, private advisory) on this repository, or
* email the maintainer address listed on the repository profile.

Include: Windows version/build, Python version, the exact `mshbox run ...` command line, what you expected
and what happened (for example "file X outside --rw was writable"). Please give us a reasonable window
(suggested: 90 days) before public disclosure. There is no bounty.

## In scope

* Writes/reads outside granted paths, network access without `--net`, children surviving timeout.
* ACEs or AppContainer profiles left behind after a normal run, a crash, or `mshbox cleanup`.
* Any case where the command runs even though sandbox setup failed (this must never happen).
* Over-broad grants (for example a grant that exposes `~/.ssh` through inheritance).
* Any case where a junction, symlink or `subst` path gets a grant onto a protected location (the grant must be checked on the resolved target).
* Any way for a sandboxed command to read or change mshbox's own journal folder.

## Detection, not prevention

AppContainer ignores DENY ACEs. mshbox therefore cannot stop a command from writing `.git/hooks`, `.git/config` or similar files inside a folder you granted with `--rw`, or from reading a `.env` there. It reports both (`p.tampered`, `p.warnings`, `mshbox: note:` lines) so the host can ask you. A report is only as good as the check: the watched list is short and only covers files directly under the `--rw` roots.

## Out of scope

* Anything reachable through a path you explicitly granted with `--rw` / `--ro`.
* Attacks that need administrator rights, kernel exploits, or sandbox-escape vulnerabilities in Windows itself.
* Surrogate-process escapes (asking an unsandboxed service to act on the sandbox's behalf) are not claimed to be covered.
