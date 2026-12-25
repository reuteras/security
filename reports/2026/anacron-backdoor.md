# Backdoor in Debian's anacron package

| Field             | Value                                                                                      |
|-------------------|--------------------------------------------------------------------------------------------|
| Source            | [oss-security, 2026-12-24][advisory], by Charlie Schaezlein on behalf of Google Security   |
| Report written    | 2026-12-24, last updated 2026-12-25 (see [Corrections](#corrections))                      |
| CVE               | None found on 2026-12-24 ([Debian security tracker][sectracker])                           |
| Affected versions | Debian `anacron` 2.3-46 to 2.3-53, and distributions that ship them                        |
| Fixed version     | 2.3-53.1 ([changelog][changelog])                                                          |
| Impact            | Local privilege escalation to root                                                         |
| My systems        | No affected system known, some not checked yet, see [My systems](#my-systems)              |
| Tracking          | [Issue #1](https://github.com/reuteras/security-reports/issues/1)                                  |

## Summary

Debian's `anacron` package contained a backdoor from 2.3-46 (December 2025) to
2.3-53. It runs one specific 4096-byte payload as root. The payload itself is
unknown; only its SHA-256 hash is in the code. An attacker must already be able
to run code on the machine, so this is not remote access by itself.

Debian's security team reverted the commit in 2.3-53.1 on 2026-12-24.

## What to do

Check the installed version:

```sh
dpkg-query -W anacron
```

| Result                          | Action                                                                  |
|---------------------------------|-------------------------------------------------------------------------|
| Not installed, or before 2.3-46 | Nothing                                                                 |
| 2.3-46 to 2.3-53                | Upgrade to 2.3-53.1 or later. If it is not offered yet (Kali), remove it with `apt purge anacron` |
| Fixed now, affected earlier     | Look at who and what could run code on the machine while it was exposed |

To look for the backdoor in the binary itself (`1` means that it is there, `0`
that it is not):

```sh
grep -ac AAAAAAABKCDX8ts7Ik86X /usr/sbin/anacron
```

`zgrep -h ' anacron:' /var/log/dpkg.log*` shows earlier versions, as far back as
the logs are kept. If untrusted code ran on an affected machine, rebuild it. The
backdoor hides its activity, so clean logs or an empty `/tmp` prove nothing.

## Timeline

| Date       | Event                                                                              | Source                      |
|------------|------------------------------------------------------------------------------------|-----------------------------|
| 2025-11-18 | Bug 1120956 asks for support for checking scripts                                  | [Debian bug][bug]           |
| 2025-11-21 | The reporter offers to write the patch                                             | [Debian bug][bug]           |
| 2025-12-15 | Author date of the commit with the backdoor                                        | [Commit][commit]            |
| 2025-12-18 | 2.3-46, the first affected version, is uploaded to unstable                        | [Changelog][changelog]      |
| 2026-11-26 | 2.3-53, the last affected version, is uploaded to unstable                         | [Changelog][changelog]      |
| 2026-11-29 | 2.3-53 migrates to testing                                                         | [Package tracker][pts]      |
| 2026-12-23 | Google reports the backdoor to Debian                                              | [Advisory][advisory]        |
| 2026-12-24 | The commit is reverted and 2.3-53.1 is uploaded; the advisory is on oss-security   | [Revert][revert], [advisory] |
| 2026-12-24 | Ubuntu bug 2194102 is opened for 26.10 and 27.04                                   | [Ubuntu bug][ubuntubug]     |
| 2026-12-25 | 2.3-53.1 is in Debian testing; Ubuntu uploads a fix for 27.04                      | [Debian archive][madison], [Launchpad][launchpad] |

## How it works

The [commit][commit] adds a real feature: anacron can check the hash of a script
before running it. The backdoor is spread over that code.

1. **Hidden hash.** An error message in `readtab.c` contains what looks like
    example output for `/usr/sbin/anacron`. It is the Base64 encoding of a file
    size, a SHA-256 hash and a path. The hash is the one of the payload.
2. **Predictable file name.** At startup, anacron builds a name of the form
    `/tmp/anacron-XXXXXXX`. The suffix comes from `random()`, seeded with the
    start time in seconds, so another process can compute it in advance.
3. **Hidden job.** If that file exists and is exactly 4096 bytes,
    `env_hash_line` decodes the hash from the error message and stores a job in
    `sen_job_rec`, the marker for the end of the job list.
4. **Lock and hash check.** `message_id_header` in `runjob.c` goes on only if
    another process holds a lock on the file, and the SHA-256 of the content
    matches.
5. **Execution.** The content of the file becomes the job's command, and
    `run_job` runs it as root.

Two things keep it quiet:

- The loops in `main.c` that print the jobs stop at `sen_job_rec`, so the extra
  job is never listed.
- The log level is lowered to critical and above while the backdoor does its
  checks (`xinit` in `global.h`). The advisory does not mention this; it is my
  reading of the commit.

The advisory has a proof of concept that replaces the hash with one for a
harmless command.

## Indicators

| Type            | Value                                                                          |
|-----------------|--------------------------------------------------------------------------------|
| Payload SHA-256 | `d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d`             |
| Payload size    | 4096 bytes                                                                     |
| Payload path    | `/tmp/anacron-` followed by seven letters or digits                            |
| After use       | The file is larger than 4096 bytes and contains the line below                 |
| Line after use  | `Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0=`                      |
| String in code  | `AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u` |

Anacron also uses `/tmp/anacron-` names for its normal temporary files, so the
name alone is not a sign of an attack.

A payload file that has been used no longer matches the size and hash. Anacron
adds mail headers and the `Message-ID` line, which is the payload's hash in Base64,
to the same file, and output from the payload can overwrite its start. Shmulik
Cohen [reported this][msg24] after testing the Debian and Ubuntu binaries, and it
matches the code. To search for both cases:

```sh
sudo sha256sum /tmp/anacron-*
sudo grep -laF 'Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0=' /tmp/anacron-*
```

The attacker owns the file and can delete it, so finding nothing does not rule out
use.

## Distribution status

Checked 2026-12-25.

| Distribution                | Version          | Status                                        | Source                       |
|-----------------------------|------------------|-----------------------------------------------|------------------------------|
| Debian 11, 12, 13           | 2.3-30, -36, -43 | Not affected                                  | [Debian archive][madison]    |
| Debian testing (forky)      | 2.3-53.1         | Fixed; had 2.3-53 until 2026-12-24            | [Debian archive][madison]    |
| Debian unstable (sid)       | 2.3-53.1         | Fixed                                         | [Package tracker][pts]       |
| Kali (kali-rolling)         | 2.3-53           | **Affected**, the fix is not in the index yet | [Index][kaliindex], [pool][kali] |
| Ubuntu 26.04 LTS and older  | Up to 2.3-45     | Not affected                                  | [Ubuntu archive][ubuntu]     |
| Ubuntu 26.10                | 2.3-50ubuntu1    | **Affected**, fix in progress. In the desktop image | [Ubuntu bug][ubuntubug] |
| Ubuntu 27.04 (devel)        | 2.3-50ubuntu1    | **Affected**, 2.3-53.1ubuntu1 is in `-proposed` | [Launchpad][launchpad]     |
| Raspbian testing            | 2.3-53           | **Affected**                                  | [Raspbian index][raspbian]   |

Kali has 2.3-53.1 in its package pool, but on 2026-12-25
`apt` in kali-rolling was still offered 2.3-53. Check what is offered with
`apt-cache policy anacron`.

Ubuntu confirms in its bug report that 26.10 and 27.04 shipped the backdoor, and that
26.04 LTS is not affected.

## Follow-up on the mailing list

Read up to 2026-12-25 01:01 UTC.

| From                       | Content                                                                                       |
|----------------------------|-----------------------------------------------------------------------------------------------|
| [Salvatore Bonaccorso][msg20] (Debian) | Confirms the revert and the new version. The payload is still not known           |
| [Christoph Anton Mitterer][msg21] | Asks if it is "merely" privilege escalation, as it needs local access first            |
| [Michal Zalewski][msg22]   | Agrees on the impact, and asks how such an out-of-place feature was accepted                  |
| [Steffen Nurpmeso][msg23]  | Asks if anyone has searched a large installation for files that match the hash                |
| [Shmulik Cohen][msg24]     | The file changes after use, see [Indicators](#indicators). Ubuntu and Raspbian are affected   |
| [Collin Funk][msg25]       | Asks if Debian has become the home of anacron because the original project is inactive        |
| [Sebastian Pipping][msg26] | Asks for statements from the patch author and the maintainer                                  |
| [Dimitri Ledkov][msg27]    | Ubuntu: 26.04 LTS and older not affected, 27.04 uploaded, 26.10 being prepared                |

Nobody in the thread reports a system where the backdoor was used, and nobody has
identified the payload. There is no statement in it from the patch author or the
package maintainer.

## My systems

| System                    | Result       | Basis                                                               |
|---------------------------|--------------|---------------------------------------------------------------------|
| Servers                   | Not affected | Debian 13 on all of them; checked that anacron is not installed     |
| Container images I build  | Not affected | The Debian-based ones found use Debian 13; none installs anacron    |
| Kali VM                   | Not affected | Anacron was never installed, see [Kali VM](#kali-vm)                 |
| Kali VM on another client | Not checked  | Tracked in [issue #3](https://github.com/reuteras/security-reports/issues/3) |
| Other Linux VMs           | Not checked  | Expected to run Debian 13 or Ubuntu 24.04, which are not affected   |
| Third-party images in use | Not checked  |                                                                     |

### Kali VM

Checked on 2026-12-24 without starting the VM: its disk was read from the host,
read-only. The VM was installed on 2026-04-11 and last used on 2026-09-18, all
within the affected period.

| Check                                                                   | Result                      |
|-------------------------------------------------------------------------|-----------------------------|
| Anacron in the package database, or its binary on the disk              | Not found                   |
| Anacron in the `dpkg` and `apt` logs, complete since the installation   | Never installed             |
| Messages from anacron in the system journal                             | None                        |
| Backdoor string, payload hash or `/tmp/anacron-` anywhere on the partition | Not found                |

The last check read the raw root partition, so it includes deleted files that
have not been overwritten, but not text inside compressed files. The VM's only
snapshot has the same content.

### New Kali VMs

My Kali VMs are built with [packer-kali][packer]. I checked on 2026-12-24
whether a new build would get the backdoor:

- The build installs from kali-rolling and does a full upgrade, so it would get
  2.3-53 if anything pulled anacron in.
- Nothing appears to. I resolved the dependencies and recommendations of the
  packages in the build, plus the installer's default tasks, against the
  current amd64 and arm64 package indexes. Anacron was not among them. This is a
  simulation, but the Kali VM above supports it for arm64: 2.3-50 was available
  to it, and anacron was not installed.
- The build [checks for it][packercheck]: it fails if an affected version is
  installed. In Kali, `task-desktop`, `chkrootkit` and `unattended-upgrades` are
  among the packages that depend on or recommend anacron, so a later manual
  install could still bring it in.

Until kali-rolling offers 2.3-53.1, run `dpkg-query -W anacron` in a new VM before
using it.

The remaining work is in
[issue #1](https://github.com/reuteras/security-reports/issues/1).

## What I verified

- **Checked myself:** the hash check, the hidden job, the file name, the lock
  and the logging changes in the commit. The string in the error message decodes
  to the hash in the advisory. Versions in the archives listed above.
- **Checked in the binaries:** Kali's amd64 and arm64 packages. The string from
  the error message is in 2.3-53 and not in 2.3-53.1.
- **Not checked:** I did not run the proof of concept, or examine the binary
  packages of Debian and Ubuntu. What the payload does, and whether the backdoor
  was ever used, is not known from these sources.

## Corrections

- 2026-12-24: the first version said that Kali was fixed. That was based on the
  package pool. The index that `apt` uses still had 2.3-53.
- 2026-12-24: an earlier version said that the Kali VM was removed and never
  checked. It was restored and checked the same day.
- 2026-12-25: a payload file that has been used does not keep its size and hash.
  The indicators now cover that.

## References

- [Advisory on oss-security][advisory]
- [Debian bug 1120956][bug], the feature request
- [Commit with the backdoor][commit]
- [Commit that reverts it][revert]
- [Debian changelog for anacron][changelog]
- [Debian package tracker][pts]
- [Debian security tracker][sectracker]
- [Versions in the Debian archive][madison]
- [Old Debian versions on snapshot.debian.org][snapshot]
- [Kali package pool][kali]
- [Kali package index (arm64)][kaliindex]
- [Kali package tracker][kalipts]
- [packer-kali][packer], the build for my Kali VMs
- [Versions in the Ubuntu archive][ubuntu]
- [anacron on Launchpad][launchpad]
- [Ubuntu bug 2194102][ubuntubug]
- [Raspbian testing index][raspbian]
- [Discussion on Hacker News][hn]

[advisory]: https://www.openwall.com/lists/oss-security/2026/12/24/12
[bug]: https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1120956
[changelog]: https://salsa.debian.org/debian/anacron/-/blob/master/debian/changelog
[commit]: https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb
[hn]: https://news.ycombinator.com/item?id=51041924
[kali]: https://http.kali.org/kali/pool/main/a/anacron/
[kaliindex]: https://http.kali.org/kali/dists/kali-rolling/main/binary-arm64/Packages.gz
[kalipts]: https://pkg.kali.org/pkg/anacron
[launchpad]: https://launchpad.net/ubuntu/+source/anacron
[madison]: https://api.ftp-master.debian.org/madison?package=anacron&f=text
[msg20]: https://www.openwall.com/lists/oss-security/2026/12/24/20
[msg21]: https://www.openwall.com/lists/oss-security/2026/12/24/21
[msg22]: https://www.openwall.com/lists/oss-security/2026/12/24/22
[msg23]: https://www.openwall.com/lists/oss-security/2026/12/24/23
[msg24]: https://www.openwall.com/lists/oss-security/2026/12/24/24
[msg25]: https://www.openwall.com/lists/oss-security/2026/12/24/25
[msg26]: https://www.openwall.com/lists/oss-security/2026/12/24/26
[msg27]: https://www.openwall.com/lists/oss-security/2026/12/25/1
[packer]: https://github.com/reuteras/packer/tree/main/packer-kali
[packercheck]: https://github.com/reuteras/packer/blob/main/packer-kali/scripts/check-anacron.sh
[pts]: https://tracker.debian.org/pkg/anacron
[raspbian]: https://archive.raspbian.org/raspbian/dists/testing/main/binary-armhf/
[revert]: https://salsa.debian.org/debian/anacron/-/commit/1a02eb9a1b1adfa23c789dfcfadab5324d498ad7
[sectracker]: https://security-tracker.debian.org/tracker/source-package/anacron
[snapshot]: https://snapshot.debian.org/package/anacron/
[ubuntu]: https://people.canonical.com/~ubuntu-archive/madison.cgi?package=anacron&text=on
[ubuntubug]: https://bugs.launchpad.net/ubuntu/+source/anacron/+bug/2194102
