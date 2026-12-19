# Security policy

poc-triage reads hostile files by design, so a flaw that lets a PoC turn it against you is a
security issue: code from the PoC that runs, an escape from the bubblewrap sandbox, a write to
disk, a request to a host that README.md does not list, a token sent to the wrong host, a
terminal escape in the output, or a PoC that gets a clean verdict by breaking the analysis
instead of the IN02 or IN05 finding the README promises.

Malware that poc-triage does not detect yet is a limitation: open an issue, or report it
privately as below if it belongs to a campaign that is still active.

## Reporting

Use GitHub's private reporting: the **Security** tab of this repository, then **Report a
vulnerability**. Do not open a public issue for it. Include the commit you tested and a file,
repository or steps that reproduce it.

Only the latest commit on `main` is supported.
