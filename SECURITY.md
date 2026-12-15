# Security Policy

## <a href="#scope" id="scope" name="scope">Scope</a>

urlfilter is a pure Go library that parses and matches AdGuard filtering rules.  It does not open network connections or handle untrusted network traffic directly.  We assume that the host application and its operator are trusted and that the application decides which filter lists to load.

The attacker we design against is the author of an untrusted filter list, rule, or URL that the host application processes.  Such input must not crash the process, cause unbounded CPU or memory consumption, or silently disable filtering.

We treat the host application’s configuration as trusted.

Problems with the contents of a particular filter list are out of scope: the lists are maintained separately from this library.

The closer a report matches the threat model above, the faster we act on it.  See [How we triage reports](#triage).

## <a href="#report" id="report" name="report">Reporting vulnerabilities</a>

Please report vulnerabilities through [GitHub Security Advisories][advisories].

> [!IMPORTANT]
> Please don’t open public issues for security vulnerabilities.

Please attach a minimal reproduction: a failing Go test, or the smallest rule and URL that trigger the problem.  Tell us what the attacker controls and what they need.

### <a href="#report-email" id="report-email" name="report-email">Email</a>

You can also send a copy of your report by email to <security@adguard.com>.  To make sure that your report reaches us, please:

1. Include the words “urlfilter” and “vulnerability” in the subject line as well as a short description of the vulnerability.  For example:

   > urlfilter rule parser vulnerability: panic on a malformed rule

1. Make sure that the message body contains a clear description of the vulnerability.

1. Keep the report short: describe the problem and how to reproduce it.

If we have not replied within 7 days, send a follow-up to <security@adguard.com> with the word “vulnerability” in the subject line.

> [!TIP]
> See also AdGuard’s [Responsible Disclosure Program (PDF)][rdp].

[advisories]: https://github.com/AdguardTeam/urlfilter/security/advisories/new
[rdp]:        https://agrd.io/rdp

## <a href="#triage" id="triage" name="triage">How we triage reports</a>

We read every report and reply to each one that describes a concrete, reproducible problem.  If the report matches the threat model above, we aim for a fix in a regular release and credit you in the advisory.

If a similar report has already been submitted, we will inform you about that.

Some reports only make sense with an attacker who already controls the host application, its configuration, or the filter lists it chooses to trust.  For such reports, we may not publish an advisory.  If you are not sure where your report falls, write to <security@adguard.com> and describe the issue.
