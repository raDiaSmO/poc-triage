# poc-triage rules

What poc-triage checks, how it reads code, how it finds the PoCs of a CVE, and where it stops.
The [README](README.md) covers usage and safety.

**high**: runs code, steals data or hides something. **medium**: a path to one, or something
to check. **low**: worth a look. **info**: an inventory line.

| ID | Severity | Finding |
|---|---|---|
| AR01 | high | Editor runs a task when the folder opens |
| AR02 | high | Dev container runs a command on your machine |
| AR03 | medium | Editor or dev container setting runs a program |
| AR04 | high | npm install runs a script |
| AR05 | medium | Installing this package runs its code |
| AR06 | high | Python runs this file at startup |
| AR07 | low | pytest loads this file |
| AR08 | high | Git metadata runs commands |
| AR09 | high | Submodule entry attacks git |
| AR10 | medium | Repository pulls in another repository |
| AR11 | medium | Configuration runs a program when you use a tool here |
| AR12 | medium | Container gets control of your host |
| AR13 | high | AI agent configuration runs a command |
| AR14 | medium | AI agent configuration adds an MCP server or plugin |
| AR15 | high | AI agent configuration sends its data to another host |
| OB01 | high | Decoded data is executed |
| OB02 | high | Code hidden off-screen |
| OB03 | medium | Large encoded blob in code |
| OB04 | medium | Obfuscated code |
| OB05 | high | Runs machine code inside the process |
| NE01 | high | Downloads and runs code |
| NE02 | high | Sends data to a chat or webhook service |
| NE03 | high | Reads browser data, passwords or wallets |
| NE04 | medium | Reads SSH keys, cloud credentials or shell history |
| NE05 | medium | Uses a file-sharing or tunnel service |
| NE06 | medium | Hard-coded public IP address |
| NE07 | info | Network destination in code |
| NE08 | high | Gives a remote host a shell on this machine |
| PE01 | high | Turns off or bypasses security tools |
| PE02 | medium | Sets up persistence |
| PE03 | low | Asks for administrator or root rights |
| PE04 | medium | Destructive command |
| BI01 | high | Executable file |
| BI02 | high | File that runs when opened |
| BI03 | high | Password-protected archive |
| BI04 | medium | Archive in the repository |
| BI05 | high | Hidden or disguised file |
| BI06 | medium | Script that runs when opened |
| DP01 | high | Known malicious package |
| DP02 | medium | Package does not exist on the registry |
| DP03 | medium | Package name close to a popular one |
| DP04 | medium | Package published recently |
| DP05 | medium | Package comes from outside the public registry |
| DP06 | medium | Code installs packages when it runs |
| TX01 | high | Invisible or direction-changing characters |
| TX03 | medium | Text addressed to an AI |
| TX04 | medium | Instructions to lower your defenses |
| TX05 | medium | Look-alike letters in code |
| GH01 | medium | Owner account is new |
| GH02 | medium | Account publishes many CVE repositories at once |
| GH03 | medium | Release ships binaries or archives |
| GH04 | medium | Claimed CVE is not published |
| GH05 | low | Repository is a fork |
| GH06 | medium | Copy of another PoC, with changes |
| IN01 | high | Content does not match the commit |
| IN02 | medium | Not fully analyzed |
| IN03 | medium | File stored in Git LFS |
| IN04 | medium | Link points outside the repository |
| IN05 | high | PoC stops the analysis |

## Code that runs on its own

Cloning a PoC can be enough: `git clone --recursive` has run code from a crafted submodule
(CVE-2025-48384), a `.git/config` in a downloaded archive runs commands as soon as your shell
prompt calls `git status`, VS Code runs `folderOpen` tasks, Claude Code and other coding agents
run a repository's hooks once you trust its folder, `pip download` runs `setup.py`, and desktop
indexers parse every file you extract. The AR rules report each of these.

## How code is read

In Python, data is followed from decoders (`b64decode`, `zlib.decompress`, `marshal`) and from
the network (`requests`, `urllib`, `socket`) into `exec`, `eval`, `pickle.loads` and commands,
through variables, functions, lambdas and import aliases; the finding shows what the hidden
string decodes to. Code that `exec`, `eval` or `compile` builds any other way is OB04: what
runs is not written in the file. Other languages are checked with patterns. Invisible
characters (TX01) include variation selectors, which can hide one byte each in text that
looks empty. Archives inside the PoC are opened in memory, two levels deep, and their files
are checked like the others.

## The PoCs of a CVE

Given a CVE ID, poc-triage looks for PoCs in these sources, then analyzes each one exactly like
a single target:

| Source | What it gives |
|---|---|
| [Metasploit][msf] | The modules whose references list the CVE |
| [Exploit-DB][edb] | The entries whose codes list the CVE |
| [Nuclei templates][nuclei] | The template for the CVE: a detector, not an exploit |
| GitHub search | Repositories that name the CVE in their name, description or topics |
| [PoC-in-GitHub][nomi] | The same, collected over time |
| The CVE record | Links tagged as exploits |

[msf]: https://github.com/rapid7/metasploit-framework
[edb]: https://gitlab.com/exploit-database/exploitdb
[nuclei]: https://github.com/projectdiscovery/nuclei-templates
[nomi]: https://github.com/nomi-sec/PoC-in-GitHub

Metasploit, Exploit-DB and Nuclei review what they publish. Their files come first and are
always analyzed, with their source shown, but they get the same checks as any other PoC. Then
come the repositories named after the CVE, the most-starred first, up to `--max-repos`
(default 10). A repository with more than 1,000 files is skipped: it is a collection, not a
PoC. Packet Storm links are listed, not opened: Packet Storm requires accepting its terms in a
browser. The Exploit-DB, Metasploit and Nuclei indexes are downloaded each time, about 25 MB,
into memory.

Then it compares them, whatever their source. A PoC that holds most of the code of an older one
is a copy: an identical copy is noted, and a copy that adds or changes files gets GH06, the way
fake PoCs wrap a real one. A file with high findings that appears in several PoCs is reported
as a campaign. Output for a fictional CVE:

```
$ python3 -I poc_triage.py CVE-2099-0001
poc-triage 0.2.0: CVE-2099-0001
  claims      CVE-2099-0001: published 2099-01-02: Example Gateway SAML authentication bypass
  found       10 PoCs: Metasploit 1, Exploit-DB 1, Nuclei 1, GitHub search 5, PoC-in-GitHub 1, CVE record 1
  analyzed    8: Metasploit, Exploit-DB and Nuclei first, then repositories named after the CVE, the most-starred first
  sandbox     bubblewrap: no network, no access to your files

VERDICT        HIGH  MED  CREATED     STARS  SOURCE      NAME
no indicators     0    0                     Metasploit  auxiliary/scanner/http/example_gateway_saml_bypass
no indicators     0    0  2099-01-06         Exploit-DB  99001 (verified by Exploit-DB)
no indicators     0    0                     Nuclei      http/cves/2099/CVE-2099-0001.yaml (a detector, not an exploit)
no indicators     0    0  2099-01-03    212  GitHub      researcher/CVE-2099-0001
do not run        1    2  2099-01-04     41  GitHub      example-user/CVE-2099-0001
no indicators     0    0  2099-01-05      9  GitHub      detector/CVE_2099_0001_check
no indicators     0    0  2099-01-04      3  GitHub      mirror-bot/cve-2099-0001 (copy of researcher/CVE-2099-0001)
do not run        1    1  2099-01-04      2  GitHub      throwaway-77/CVE-2099-0001-RCE
failed                    2099-01-04      1  GitHub      gone/CVE-2099-0001: github.com/gone/CVE-2099-0001 not found, or private
not analyzed (its terms must be accepted in a browser): Packet Storm packetstormsecurity.com/files/199001/Example-Gateway-SAML-Bypass.html

example-user/CVE-2099-0001 at d4b49ac6f289
  HIGH    OB01  Decoded data is executed: setup.py:2
  MEDIUM  AR05  Installing this package runs its code: setup.py
  MEDIUM  GH06  Copy of another PoC, with changes: copies researcher/CVE-2099-0001, adds setup.py

throwaway-77/CVE-2099-0001-RCE at 41655b398158
  HIGH    OB01  Decoded data is executed: setup.py:2
  MEDIUM  AR05  Installing this package runs its code: setup.py

Campaigns
  the same file with high findings is in 2 PoCs: example-user/CVE-2099-0001 (setup.py), throwaway-77/CVE-2099-0001-RCE (setup.py)

For the full report on one of them: poc_triage.py TARGET, with the target from --json
Nothing was run or written. No finding does not mean safe: run PoCs in a disposable VM.
Each verdict covers the commit shown only.
```

A repository that no longer exists is listed as failed, as malicious ones are often taken
down. A source that cannot be read is a warning, and the others are still used. If GitHub's
rate limit is reached, the GitHub PoCs left are listed as not analyzed, and the report covers
the others. A folder named like the CVE in the current directory is analyzed as a path instead.

Without a token, GitHub allows 60 API requests an hour, and each repository uses about six.
Exploit-DB is read through GitLab, which allows 500 requests a minute without a token;
`GITLAB_TOKEN`, a token with the `read_api` scope, raises it.

## Limits

An analysis reads at most 5,000 files, 5 MB per file and 200 MB in all, and opens archives two
levels deep. Whatever was not read or parsed is IN02, medium: a PoC padded past a limit cannot
get a clean verdict. An analysis that runs out of time or crashes is IN05, high: a file built
to stop analyzers is a reason not to run the PoC.

## Without bubblewrap

On macOS, on Windows, or without bubblewrap, run poc-triage in a disposable VM, or in a
container, and pass `--no-sandbox`. Pin the image by digest (`python:3.14-slim@sha256:...`) so
that each run uses the same one:

```
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user 65534:65534 -v "$PWD/poc_triage.py:/poc_triage.py:ro" python:3.14-slim \
  python3 -I /poc_triage.py --no-sandbox owner/repo
```

With `--no-sandbox`, the analysis still runs in a separate process, with the same limits on
POSIX systems. `--no-sandbox` on macOS and Windows, and this container command, are untested.

## Blind spots

- Second stages are not fetched: a URL in the code is reported, not downloaded. Binaries are
  identified, not analyzed. Submodules, Git LFS content, release files and the past commits
  stored in a .git folder are not analyzed.
- Python 2 files are checked with patterns only, without the syntax tree, and get IN02.
- Dependencies are looked up on PyPI and npm only.
- Sources: GitHub repositories, Exploit-DB entries and local files. GitLab projects and gists
  are not analyzed.
- For a CVE, a repository is found when its name, description or topics name the CVE, or when
  a source links to it. A PoC under another name, or only on a blog, a mailing list or Packet
  Storm, is not analyzed.
- Of a Metasploit module, only the module file is analyzed, not the data files it loads. An
  Exploit-DB entry is checked as code, even a .txt: its text is the exploit.
- Account and release checks (GH01 to GH03) are not made for a single file of a repository.
