# Sniffles: technical document

How Sniffles works inside, for version 0.12.0.

## Contents

1. [What Sniffles is](#1-what-sniffles-is)
2. [How it works, in short](#2-how-it-works-in-short)
3. [The parts of the program](#3-the-parts-of-the-program)
4. [The checkup](#4-the-checkup)
5. [The rules that decide](#5-the-rules-that-decide)
6. [The 18 checks](#6-the-18-checks)
7. [Check a file](#7-check-a-file)
8. [The locked room](#8-the-locked-room)
9. [The second opinion](#9-the-second-opinion)
10. [Fixes and undo](#10-fixes-and-undo)
11. [Clean up](#11-clean-up)
12. [Keep watch](#12-keep-watch)
13. [Microsoft Defender exceptions](#13-microsoft-defender-exceptions)
14. [The window](#14-the-window)
15. [What it stores, and where](#15-what-it-stores-and-where)
16. [How Sniffles protects itself and the user](#16-how-sniffles-protects-itself-and-the-user)
17. [Speed](#17-speed)
18. [Install, update, uninstall](#18-install-update-uninstall)
19. [Build, test, release](#19-build-test-release)
20. [How to add a check or a fix](#20-how-to-add-a-check-or-a-fix)
21. [Limits, and what has not been tried](#21-limits-and-what-has-not-been-tried)
22. [Version history](#22-version-history)
23. [Words used here](#23-words-used-here)

## 1. What Sniffles is

Sniffles is a free Windows program that looks for signs of malware and risky settings. It explains what it finds in plain English and can fix some of it, with undo.

It works **next to** an antivirus, not instead of one:

| | Antivirus | Sniffles |
|---|---|---|
| Main question | "Do I know this file?" | "Does this belong here, and how does it start?" |
| When | All the time, before a file opens | When asked, or shortly after something changed (Keep watch) |
| Can stop a program as it starts | Yes, with a driver | No |
| Good at | Known malware | New malware that hides in odd places or abuses Windows' own tools |

These rules shape the whole design:

- **A checkup changes nothing.** It only reads.
- **The user decides.** Every fix asks first. There is one exception, "Hold bad downloads", and it only works after the user has switched it on.
- **Every fix can be undone**, except "Delete for good", which says so.
- **It is honest.** It never says "virus" or "safe", gives no made-up score, and never shows an unfinished check as clean.
- **Files stay on the PC.** No account, no tracking, no update check. Sniffles goes online for one thing, to look up programs in Microsoft's list. Section 7 says what Microsoft can see then, and how to switch it off.

## 2. How it works, in short

There are four things a user can do, and they share the same rules:

```text
  Check my PC          Check a file         Keep watch            I opened something bad
  (18 checks)          (before opening)     (in the background)   (8 steps to follow)
       |                     |                    |
       +----------+----------+--------------------+
                  |
                  v
      Shared rules: where is it?  who signed it?  what does its command do?
      Second opinion: what does the antivirus on this PC say?
                  |
                  v
      Finding:  Serious  /  Worth a look  /  Note
                  |
                  v
      The user picks a fix  -->  Vault: check, save the undo, then change
                                          |
                                          v
                                 Changes made: undo any time
```

### An example from start to end

A cracked game leaves a folder behind in `AppData\Local\Microsoft\Windows\Caches`, with its own copy of `MSBuild.exe` and a project file. A scheduled task starts it at every sign-in. `MSBuild.exe` is a real, signed Microsoft program, so checking only the signature would find nothing wrong.

1. **Hidden program folders** finds the project file, sees `MSBuild.exe` next to it, and marks the folder as Serious.
2. **Scheduled tasks** reads the task's command. The rule "starts MSBuild on a project file" makes it Serious too.
3. The window says "2 serious problems found" and shows **Clean up**.
4. The user presses it, sees the list, and says yes.
5. Sniffles closes the program, turns the task off and moves the folder into the vault.
6. It checks the whole PC again straight away.
7. If Keep watch is on, it looks again about ten minutes later and says whether anything came back.

This is the pattern of a real malware family, PavinLoader, and the tests include it.

## 3. The parts of the program

| Part | What it is |
|---|---|
| `src/Sniffles.Core` | All the logic: checks, rules, fixes, vault, locked room. No windows in here |
| `src/Sniffles.App` | The window, the background watcher and the start of the program |
| `tests/Sniffles.Tests` | The automatic tests |
| `tools/IconMaker` | Makes the icon file from the same drawing as the mascot |
| `installer/Sniffles.iss` | The setup program |
| `release.ps1` | Builds, tests and packs a release |

**Technology:** C# on .NET 10, WPF for the windows, Inno Setup for the installer. Compiler warnings count as errors. There are two outside packages in the program: `System.Management` (Microsoft, to talk to WMI) and `SharpCompress` (MIT licence, to read RAR, 7z and tar).

### One program, three roles

`Sniffles.exe` is one file that behaves differently depending on how it is started:

```text
  Sniffles.exe                 the window          rights of the user, or administrator if asked
  Sniffles.exe --watch         Keep watch          rights of the user, no window
  Sniffles.exe --read-packed   the locked room     almost no rights at all
```

`Program.Main` looks for `--read-packed` first, before it loads anything for windows. That keeps the locked room quick and small.

### Command line

| Argument | What it does |
|---|---|
| `--scan` | Opens and starts a checkup |
| `--clean` | Does a checkup, then asks the Clean up question. It never cleans without a yes |
| `--check <path>` | Opens with that file or folder checked. The right-click menu uses this |
| `--page startup`, `help`, `watch` or `changes` | Opens on that page. Used by the messages of Keep watch |
| `--report <file>` | Does a checkup without a window and writes a report |
| `--watch` | The background watcher |
| `--resume-watch` | The same, but only if the user had it switched on. The installer uses this |
| `--light`, `--dark`, `--offscreen`, `--hurry` | For testing |

## 4. The checkup

`Scanner.RunAsync` runs all 18 checks, four at a time. The two slow ones start first, or the user would wait for them alone at the end.

Each check is a class with a name, a description and one method, `Run(context)`. It reports through the context:

- `Count()`: one more thing looked at
- `Add(finding)`: something worth telling
- `Limit(text)`: something it could not see, for example without administrator rights

### Findings

| Level | Shown as | Meaning | Example |
|---|---|---|---|
| `Danger` | Serious | Strong sign of malware, or nobody is on guard | An unsigned program starting from a temp folder |
| `Review` | Worth a look | Odd, but often harmless. The user has to recognise it | An unsigned program starting from the user's folder |
| `Info` | Note | Good to know | Windows hides file endings |

A finding holds a title, the reason in plain words, the place, technical details (behind "Details"), and any fixes on offer. It can also hold a clue about who made the program, and a link to the right Windows Settings page.

### Results that can be trusted

- **One broken check never stops the others**, and it is shown as "Couldn't check it all".
- **A check that could not see everything is never shown as clean.** The best it can get is "Incomplete".
- Texts are cut at 400 characters, because hidden commands can be huge.

### "I know this one"

The user can vouch for findings that are Worth a look or a Note. The list stores the title, the place **and the reason**. So if the same program starts to look bad in a new way, it shows up again.

Serious findings can never be hidden. If malware writes itself into this list, a Serious finding still shows.

## 5. The rules that decide

The rules are plain functions without side effects, so they can be tested with any input.

### Where is it? (`PathRules`)

| Question | True for |
|---|---|
| Is it temporary? | `AppData\Local\Temp`, `Windows\Temp`, `C:\Temp` |
| Is it disguised? | Anything in `AppData\Local\Microsoft\Windows`. Windows keeps its own data there, and programs don't live there |
| Can any program write there? | Everything except `Windows` and `Program Files` |
| Is it a Store app? | `WindowsApps`, `SystemApps`. Windows checks those as a whole package, so they are skipped |

Below, "hiding place" means temporary or disguised.

### Who signed it? (`SignatureVerifier`)

Sniffles asks Windows itself (`WinVerifyTrust`). It first checks the signature inside the file. If there is none, it looks in the Windows catalogs, because most files that come with Windows are only signed there.

| Answer | Meaning |
|---|---|
| Valid | Signed, and Windows trusts the signer |
| Not signed | No signature |
| Untrusted | There is a signature, but Windows doesn't trust it. Treated like "not signed" |
| Tampered | The file was changed after it was signed |
| Unreadable | Sniffles may not open it |

This works without internet, so a certificate that was withdrawn later still counts as valid.

### Things that start by themselves (`AutoStart`)

Startup entries, scheduled tasks, services and running programs are judged like this:

| File | In a hiding place | In a user folder | In Windows or Program Files |
|---|---|---|---|
| Tampered | Serious | Serious | Serious |
| Not signed or untrusted | **Serious** | Worth a look | Note |
| Valid signature | Worth a look | nothing | nothing |

If the program no longer exists, it is a Note: usually left over from something uninstalled.

The **command** is judged as well, with the rules below. The more serious of the two answers wins.

### What does the command do? (`CommandRules`)

Malware often starts real, signed Windows programs, so only the command gives it away.

| Pattern in the command | Result |
|---|---|
| PowerShell with an encoded (scrambled) command | Serious |
| PowerShell that downloads **and** runs code | Serious |
| PowerShell that only downloads | Worth a look |
| MSBuild with a project file | Serious |
| `mshta` with a web address or script | Serious |
| `mshta` with anything else | Worth a look |
| `regsvr32` or `rundll32` running script or web content | Serious |
| `certutil` or `bitsadmin` downloading or decoding | Serious |
| `msiexec` installing from a web address | Serious |
| A script in a hiding place | Serious |
| A script in a user folder (Node.js tools excepted) | Worth a look |

Windows accepts paths with spaces and no quotes, which can mean several things. `CommandLine` tries each possible program path in turn, like Windows does, to find out what really starts.

### Pasted commands (`PastedCommands`)

Fake "I'm not a robot" pages ask people to press Windows+R, paste something and press Enter. Nobody types a hidden window or a "captcha" remark by hand, so these rules are stricter. The command must use a tool such as PowerShell, `mshta`, `curl` or `cmd`. Then it is:

- **Serious** if it matches a serious rule above, talks about robots or verification, hides its window, or uses the internet and chains several commands
- **Worth a look** if it only uses the internet

Characters that Windows ignores (`^` and `` ` ``) are taken out first, because attackers use them to break up words.

### Clues (`Maker`)

For an unsigned program that is Worth a look, Sniffles adds a clue if it can. Either other files in the folder are signed by the same company (two or more files, Microsoft not counted), or the file names a company itself. Both can be faked, so **a clue never makes a finding less serious**.

## 6. The 18 checks

"Admin" means the check sees more, or only sees something, as administrator.

| # | Check | Where it looks | What it reports | Admin |
|---|---|---|---|---|
| 1 | Windows protection | Windows Security Center, registry, Windows Update | No antivirus on (Serious), antivirus out of date, firewall, admin prompts or SmartScreen off, hidden file endings, known bad drivers allowed, memory integrity off, no update for 45 days, Keep watch switched off by something else, folders Defender skips | Yes |
| 2 | Startup programs | `Run` and `RunOnce` in the registry, for this user and for everyone, and both Startup folders | The rules of section 5 | |
| 3 | Scheduled tasks | Every enabled task that starts a program, hidden ones too | The rules of section 5 | Yes |
| 4 | Services | All services that aren't disabled, and the library behind each `svchost` service | The rules of section 5 | |
| 5 | Running programs | All running programs | The rules of section 5, and fakes: a program called `svchost.exe` that isn't in the Windows folder is Serious | Yes |
| 6 | Pasted commands | What Windows remembers of Windows+R and File Explorer's address bar | The rules for pasted commands | |
| 7 | Hidden program folders | `AppData\Local`, `AppData\Roaming` and `ProgramData`, six levels deep | A copy of MSBuild next to a project file (Serious). A project with a start script (Worth a look, or Serious in a disguised folder) | Yes |
| 8 | Saved installers | The copies Windows keeps of `.msi` files | Unsigned ones that carry MSBuild and a project file, or use a known company's name and run a hidden command (Serious). One of those signs alone, name or command: Worth a look | Yes |
| 9 | Unwanted programs | The list of installed programs | Programs that often come along with other downloads | |
| 10 | Sign-in and program hijacks | Winlogon, `AppInit_DLLs`, Image File Execution Options, SilentProcessExit | A replaced desktop, an extra sign-in program, programs redirected to another one | |
| 11 | Hidden event triggers | WMI, `root\subscription` | Rules that run a command or script when something happens | Yes |
| 12 | Second opinion | Downloads, Desktop, temp and data folders | Files the PC's own antivirus calls harmful. See section 9 | |
| 13 | Browsers | Settings of Chrome, Edge, Brave, Vivaldi and Firefox, and browser shortcuts | Extensions from outside the store, unknown search engines, start pages, doctored shortcuts | |
| 14 | Discord | The small file that Discord, its PTB and its Canary version start with, and the program folder | Extra code that goes online, starts programs or hides itself (Serious). Another addition, such as BetterDiscord or Vencord (Worth a look) | |
| 15 | Website redirects | The hosts file | Security or update sites that are blocked, and names sent to an address on the internet (both Serious) | |
| 16 | Internet settings | Proxy and DNS | A proxy, a proxy script, an unknown DNS server (Note) | |
| 17 | Forced browser extensions | Policies of Chrome, Edge and Brave | Extensions the user can't remove | |
| 18 | Temporary files | The user's temp folder | More than 500 MB (Note) | |

Some details worth knowing:

- **Running programs.** A suspicious command of a program that is running is only Worth a look, because developer tools and installers use the same commands while people work.
- **Program hijacks.** Some good tools replace another program on purpose, such as Process Explorer for Task Manager. If the replacement is signed and in its own folder, it is Worth a look, not Serious. This exception never applies to programs that anyone can start from the locked screen (such as `sethc.exe` and `utilman.exe`), because replacing one of those opens the PC without a password.
- **Discord.** The file `discord_desktop_core\index.js` normally has one line, which starts the real app. Stealers add their code there, because it then runs inside Discord and gets the new sign-in even after a password change.
- **The wrong account.** Checks that look at the user's own places (`ICheck.LooksAtUser`) are never reported as clean when Sniffles runs as another account than the one that is signed in. See section 21.
- **Unwanted programs** and **forced extensions** have no fix. Sniffles points to the right place instead.

## 7. Check a file

The user drops a file or folder on the window, picks one, or right-clicks it and chooses **Check with Sniffles**. The file is read but never started.

```text
  name  -->  first bytes  -->  signature  -->  antivirus  -->  what kind is it?
                                                                    |
              +----------------+---------------+------------+-------+--------+
              v                v               v            v                v
        zip, RAR, 7z, tar   disc image     document     script or       other program
        locked room         careful        with macros  shortcut        who made it?
                                           careful      read commands   stuffed with nothing?
```

There are three answers. Each says what to do, so the user doesn't have to guess:

| Answer | On screen |
|---|---|
| Stop | "Don't open this" |
| Careful | "Is this the real ...?", "I don't know this one" or "Careful with this one" |
| Fine | "Good, it's the real ..." or "Nothing wrong that I can see" |

The most serious reason decides. What leads to **Stop**:

- A name in disguise, like `movie.mp4.exe`, or invisible characters in the name
- A file that is really a program but has a harmless ending such as `.jpg`
- A signature that no longer matches the file
- The antivirus says it is harmful
- An unsigned program, disc image or packed file that looks like a crack, cheat or pirated copy, by its name or the website it came from
- A note in the same folder or packed file that tells you to switch off your antivirus
- A script or shortcut with a Serious command
- An unsigned program over 100 MB whose second half is filled with nothing, a trick to be too big for antivirus programs

What leads to **Careful**: an unsigned program, a program or another packed file inside a packed file, a password on it, a disc image, a document that can hold macros, or a file that can't be read.

More details:

- **Where it came from.** Windows stores the download address in a hidden note (`Zone.Identifier`). Only the name of the website is shown.
- **What other antivirus programs say.** For a Careful file there is a button that opens VirusTotal, a website with the answers of about 70 antivirus programs. Its address has the file's fingerprint in it. The file itself is not sent, and nothing happens before the user agrees.
- **Cracks and pirated copies.** Sniffles also names a free, legal choice, for example Photopea instead of Photoshop. Names only, no links, because a link can end up in the wrong hands later.
- **Folders.** It lists up to 5,000 files and looks closely at up to 400 that can do something. If there are more, it says so.

### Real or not?

"Nobody signed it" is no answer for someone who just wants to know if a download is good. So Sniffles looks it up in the list of programs that Microsoft keeps for its installer **winget**, with about 17,700 programs. The code is in `RealOrNot.cs`, `InstallerList.cs` and `InstallerIndex.cs`.

```text
  names in the file  -->  search the list  -->  up to 6 programs, 3 versions of each  -->  same fingerprint?
  (on this PC)            (on this PC)          (their details come from Microsoft)          |            |
                                                                                            yes           no
                                                                                   "it's the real one"    see below
```

| Result | Answer |
|---|---|
| The fingerprint is in the list | Good: exactly the file that is known as this program |
| Signed, and the signer makes a program with exactly this name | Good, without asking for any details |
| The name is in the list, the fingerprint isn't | "Is this the real ...?", with a button to the maker's website |
| Not in the list | "I don't know this one" |
| No answer, for example without internet | The same, and it says that it couldn't look |

- **What goes out.** Sniffles downloads the whole list (about 4 MB), at most every seven days, or after three hours if something wasn't found. The search happens on the PC. Then it asks for the details of the programs that could fit, so Microsoft can see those names, and the PC's internet address like any website. The file, its name and its fingerprint are never sent.
- **Why the list can be trusted.** It is signed by Microsoft, and that is checked each time it is read. It holds the fingerprint of each program's version file, that file holds the fingerprints of the details, and those hold the fingerprints of the installers. Anything that doesn't fit is thrown away.
- **Stop stays Stop.** A file with a serious reason against it is not looked up at all.
- **Real doesn't always mean wanted.** Programs that let others control the PC, such as AnyDesk, get a warning about phone scams. Programs known for bringing others along get one too.
- **When it is used.** In Check a file, and in Keep watch for a new download that would otherwise get a Careful. Not for files inside a folder.
- **It can be switched off** on the Check a file page. Sniffles then doesn't go online at all.

How well it finds programs was measured with 120 random ones, only by the file name of their installer: 97 were found. A typical answer took 0.7 seconds, the slowest 3. Programs also carry their name inside, which was not used in this measurement.

## 8. The locked room

Packed files are risky to read: a zip or RAR can be made to attack the program that opens it. So Sniffles starts a second copy of itself for this, in a place where it can do no harm. There is one exception, described at the end of this section.

```text
  Sniffles (user's rights)                     Locked room (almost no rights)
  ------------------------                     ------------------------------
  opens the packed file, read only
  starts the room and lends it   ----------->  gets this one open file
  that one open file                           reads the names and contents in memory
  checks every number and size   <-----------  sends back names and bytes
  uses them only to look at                    is closed
```

It uses two features of Windows:

| Feature | What it takes away |
|---|---|
| **AppContainer**, the box Windows made for Store apps | The user's files, the network. It gets no permissions at all |
| **Job object** | Starting other programs, the clipboard and other windows, and more than 1 GB of memory. It ends together with Sniffles |

The room also doesn't get the user's environment variables, because people keep keys and passwords in there. It gets only what Windows needs to start it.

**The answer from the room is not trusted either.** Every length is checked against fixed limits before it is used:

| Limit | Value |
|---|---|
| Files in one packed file | 20,000 |
| Contents, all together | 256 MB |
| One program inside | 64 MB |
| One text note inside | 256 KB |
| Time to start | 20 seconds |
| Time to read | 60 seconds |

**If something goes wrong:**

- The archive makes the reader crash or hang: the room is closed, and the answer is "I couldn't look inside". The file is never read outside the room after that.
- Windows won't start the room at all: Sniffles reads the file itself, because the archive had no chance to do anything yet. **As administrator it refuses instead.** It tries the room again after ten minutes.

The room needs Sniffles to be in Program Files, because AppContainers may read that folder.

## 9. The second opinion

Windows has a door for asking the installed antivirus about a piece of data, called AMSI. Sniffles uses it, so it can profit from the antivirus without a malware list of its own.

**Which files.** Programs and scripts (14 kinds, such as `.exe`, `.dll`, `.msi`, `.js`, `.ps1`) up to 32 MB, four folders deep, in Downloads, the Desktop, the temp folder, `AppData\Roaming`, `AppData\Local\Microsoft\Windows`, the public Downloads folder, and folders the user chose in their browser.

**The steps:**

1. Ask a harmless question first ("Hello, anyone there?"). No answer means the antivirus is off, and the check says so.
2. Sort the files, newest first.
3. Skip files that were asked about recently, and signed files.
4. Show the others to the antivirus, one at a time.
5. Stop after 20 seconds. If files are left, say that only the newest were done.

**Only "harmful" counts.** A paused antivirus gives the same answer as one that found nothing, so a quiet answer is never shown as "safe".

**Remembering answers.** To save time, Sniffles remembers files that needed no further look, by a fingerprint (SHA-256) of the whole content. A changed file is therefore a new file, whatever its name and date say.

- Files newer than 14 days are asked about again after one day, others after seven days.
- "Harmful" is never remembered, only asked again.
- With another antivirus, all answers are dropped.
- A checkup as administrator doesn't use this memory, because any program could write to it.

For this, Sniffles sends nothing over the internet. The antivirus may check files online, depending on its own settings.

## 10. Fixes and undo

Only the code in `src/Sniffles.Core/Fixes` changes the PC on the user's behalf. (The other things Sniffles writes are its own small data files and its own startup entry for Keep watch.)

Each fix is a `Change`. It holds everything needed to undo it, and it has these methods:

| Method | Job |
|---|---|
| `Check` | Is everything still as it was in the checkup, and is it safe to change? If not, stop |
| `Apply` | Make the change |
| `Undo` | Put it back, but never over something newer |
| `IsSettled` | Is there nothing left to do? |

### The vault

`Vault` carries out every fix, always in this order:

```text
  1. Check           still the same as in the checkup?
  2. Save            write the undo record to disk
  3. Apply           make the change
       |
       +-- it failed?  Undo at once, and remove the record
```

The record is saved **before** the change. So a crash or power cut never leaves a change that can't be undone.

**There are two vaults, for a reason.** Undo writes files and settings from what the vault says. If an administrator's undo trusted a folder that any program can write to, malware could change the record and use Sniffles to get administrator rights.

| Changes made | Stored in | Who can write there |
|---|---|---|
| as a normal user | `%LOCALAPPDATA%\Sniffles\Vault` | Programs of that user |
| as administrator | `Program Files\Sniffles Vault` | Only administrators |

### All fixes

| Button | What it does | Undo | Admin |
|---|---|---|---|
| Quarantine file / folder | Closes the program and moves it into the vault | Moves it back | Only in Program Files or Windows |
| Remove from startup | Removes one startup entry; the program stays | Writes the same entry back | For entries of all users |
| I've dealt with it | Takes a pasted command off Windows' list. It doesn't undo what the command did | Puts it back on the list | |
| Turn off task | Disables a scheduled task | Enables it | Windows decides |
| Turn off service | Stops a service and disables it | Sets the old start type | Yes |
| Put back to normal | Restores a hijacked sign-in or program setting | Writes the changed value back | For settings of all users |
| Remove trigger | Removes a WMI trigger and its links. The event filter stays, as it does nothing alone | Makes the same trigger and links again | Yes |
| Remove redirects | Takes only the bad names out of the hosts file | Adds those names again, keeping newer lines | Yes |
| Clean this shortcut | Removes the added part from a browser shortcut | Restores the shortcut file | For shared shortcuts |
| Repair Discord | Closes Discord and writes its normal start file back | Restores the changed file | |
| Show file endings | Makes Explorer show `.exe` and other endings | Hides them again | |
| Remove exception | Takes an item off Defender's list of things to skip | Puts it back on the list | Yes |

### Quarantine in detail

**On the same drive** the file or folder is renamed into the vault, which is quick.

**On another drive** a plain move isn't good enough: Windows can say "done" and leave the original behind when it is in use. So Sniffles does it in steps, and can go back from each one:

1. Rename the original to `<name>.sniffles-<id>`, so nothing can start it under its old name.
2. Copy it into the vault as `part`.
3. When the copy is complete, rename `part` to `item`.
4. Delete the renamed original.

After a power cut, the names show how far it got. An `item` is always complete.

**If a program won't let go of a file**, Sniffles as administrator asks Windows to move it at the next restart, before programs start (`MoveFileEx`). This works only on the same drive as the vault. The user can call it off until then. It must be **Restart**: with Shut down, Windows usually skips this.

**What is never moved:**

- Windows files, except saved copies of installers
- Store apps
- Sniffles itself, and what is already in quarantine
- Whole drives, and folders that hold the user's other programs or files, such as `AppData`
- Folders with more than 500 files and folders inside
- Anything on a network
- Anything whose path goes through a link, because a link could lead into Windows

## 11. Clean up

**Clean up** deals with all serious findings in one go. It uses the same fixes and the same vault, so each step can still be undone on its own.

**What is in the list:** only fixes of Serious findings. Things that are Worth a look are never part of it, because a wrong guess there must stay the user's decision. "I've dealt with it" is left out too, because only the user can say that.

**The order matters:**

1. **Services** are turned off first. If only their program were closed, Windows would start it again.
2. **All programs that will be moved are closed together.** Otherwise one could put back the startup entry of another.
3. **Everything that starts them** is removed: startup entries, tasks, triggers, hijacked settings.
4. **Folders** are moved, then **single files**. What was inside a moved folder is already settled and skipped.

If one step fails, the others go on, and the user hears what didn't work.

If any step needs administrator rights, Sniffles asks to restart as administrator and checks again. It then shows the list. Nothing happens until the user says yes.

### The second look

Straight after cleaning, Sniffles checks the whole PC again. It also remembers what it cleaned, by title and place, and compares later:

- **Normally** the second look is due after nine minutes, because malware that comes back often does so within minutes.
- **If something waits for a restart**, it is due after that restart.

Keep watch does the second look by itself. Without Keep watch, the start page offers it. If something is there again, the message is "It came back": something on the PC keeps putting it there, so go offline and run a full antivirus scan.

## 12. Keep watch

Keep watch is off until the user switches it on. It is a second copy of Sniffles without a window, started with Windows through a normal startup entry that the user can see in Task Manager.

It almost never looks around by itself. **Windows tells it** when something changes, so it uses no processor time in between.

| It notices | How | Then |
|---|---|---|
| A new download | Watches the Desktop, Downloads and browsers' own download folders | Waits until the file is complete, checks it like "Check a file", and speaks up for Stop or Careful |
| An unpacked folder | The same folders, one level and deeper | Waits until it has been quiet for a second, then looks at everything in it. See below |
| A new startup program | Registry and folder notices, three seconds after the last change | Compares with what it knows and names what is new |
| A pasted command | Registry notice on the Windows+R list | Warns at once if it is Serious, and opens the 8 steps |
| The antivirus is off | Looks every 10 minutes | Tells the user after two looks in a row, once |
| Time for a checkup | Looks every 10 minutes | A full checkup every 7 days, only when plugged in and at low priority. It speaks up only for something Serious |
| Time for a second look | Looks every 10 minutes | See section 11 |
| Something switched Keep watch off | Its own startup entry changes | Tells the user |

Three choices behind this:

- **It learns before it warns.** The first look at startup programs only records what is normal on this PC. A program is recognised by its kind, name and file name, not by folder or version, so updates don't cause alarms.
- **It never puts itself back.** If something removes its startup entry, it says so and leaves it at that. A program that can't be removed is exactly what Sniffles warns about.
- **It can't stop a program as it starts.** That needs a driver, and is the antivirus's job.

Only one watcher runs at a time (a mutex takes care of that). The installer can ask it to stop through a named event.

### Unpacked folders

The files of an unpacked zip arrive one by one, but belong together. `FolderBatches.cs` collects them per folder, until nothing has arrived for one second (or ten seconds have passed), and hands them on as one.

- **A new folder** is checked as a whole, with the notes in it, and gives one message at most for what is only Careful.
- **A folder that was already there** only gets its new programs checked, and only Stop is worth a message. Whoever writes programs makes unsigned ones all day.
- `node_modules` and `.git` are skipped. If the user picked a whole drive or their own user folder for downloads, only files directly in it are watched.

### Hold bad downloads

This is a second switch on the Keep watch page, also off until the user turns it on. With it, a dangerous download is locked away as it arrives, instead of only reported. The code is in `Holding.cs`.

```text
  file arrives  -->  block it   -->  put back before?  --yes-->  leave it alone
                                          | no
                                          v
                                    check the file
                                          |
             +----------------------------+-------------------+
             v                            v                   v
           Stop                        Careful              Fine
   close it if it is open,           warn, leave          say nothing
   move it into the vault,           the file alone
   then tell the user
```

- **Only for Stop**, the answer "Don't open this". A wrong guess about anything less stays the user's decision.
- **The same vault as every other fix.** The file is listed under Changes made, with the reason, and can be put back or deleted for good.
- **The user has the last word.** When a file is put back, Sniffles remembers its size and fingerprint and leaves it alone from then on. If the content changes, it is a new file. The last 100 are remembered.
- **Was it already open?** Then Sniffles closes it, says that it may have done something first, and opens the eight steps.
- **If it can't be moved**, for example because another program is using it, Sniffles tries three times and then warns as usual, once.
- **From another drive** it holds files up to 1 GB. They have to be copied, and a huge file could fill up the Windows drive.

- **In an unpacked folder** it takes the dangerous files, one by one, and leaves the rest of the folder.

**Blocking while it looks** (`StartBlock.cs`). A file could be opened in the moment before the answer is there. So as soon as it arrives, Sniffles adds one line to the file's own permissions: nobody may run this. Reading still works, for the check and for the antivirus. After the check it takes exactly that line away again, and the permissions are the same as before, byte for byte in the tests.

- It works for what Windows starts itself: `.exe`, `.scr`, `.com`, `.pif`, `.bat`, `.cmd` and `.cpl`. A script such as `.vbs`, and an `.msi`, are only *read* by another program, so this doesn't stop them.
- It works for files directly in a download folder, not for those in an unpacked folder, and not on drives without permissions, such as many USB sticks.
- It ends by itself after 30 seconds, whatever happens. If Sniffles is stopped halfway, it finds the file in `checking.json` at the next start and frees it.
- The file is remembered by Windows' own number for it, not kept open. An open file can't be replaced, and that would get in the way of browsers.

It is not the same as the real-time protection of an antivirus. In tests a small dangerous file was gone about 0.1 seconds after it arrived, and a small harmless program could start after less than 0.1 seconds. Bigger files take longer. Between the arrival and the block there are a few thousandths of a second: too short for a person, but a program that waits for the file could be quicker.

## 13. Microsoft Defender exceptions

Defender has a list of folders, programs and file types that it skips. Malware likes to add itself. The Windows protection check reads this list as administrator.

| On the list | Defender is on guard | Another antivirus is on guard |
|---|---|---|
| A whole drive, user folder or other big area | Serious | Worth a look |
| Something else | Worth a look | Worth a look |

If the item no longer exists, the card says so.

Removing an item is harder than it sounds:

- The list is in the registry, but **even an administrator can only read it**. Only Defender can change it, so Sniffles has to ask Defender, through WMI.
- While another antivirus is in charge, **Defender is asleep** and doesn't answer. Windows Security then shows "No existing exclusions", even if there are some.
- Defender wakes up when the user switches on **Periodic scanning**. On the PC where this was tested, that lasted only 5 to 15 seconds.

So Sniffles puts the job in a queue and shows a card that says how to wake Defender. It looks every 0.4 seconds. As soon as Defender answers, it does everything in the queue at once. Then it reads the list again to see if the change really happened. "Never mind" empties the queue, and closing the window does too.

## 14. The window

| Page | What it is for |
|---|---|
| Checkup | The big button, the result, and everything that needs attention |
| Check a file | Drop or pick a file or folder |
| I opened something bad | Eight steps in the right order, from "pull the plug on the internet" to "start fresh" |
| Keep watch | Switch it, and Hold bad downloads, on or off |
| Changes made | Undo, or delete for good |
| Things you vouched for | Take back an "I know this one" |
| What I check | All 18 checks with their results |

How it is built:

- **The mascot's face shows the result**: idle, looking, happy, suspicious or sick. It is drawn in code (`Mascot.cs`), and the app icon is made from the same drawing.
- **All colours are in `Palette.cs`**, for light and dark. Text has a contrast of at least 4.5 to 1. High contrast themes replace all colours.
- **Red always means trouble.** So the app doesn't use the accent colour of Windows, which could be red.
- **One main button per page.** In a risky question, such as "Delete for good", pressing Enter means no.
- **Tone.** Friendly and a bit funny, but serious findings are never joked about.
- **Accessibility.** Buttons have full names for screen readers, messages are read aloud, and animation follows the Windows setting.

Work happens in the background, so the window stays responsive. Only one change can run at a time.

### Reports

**Save report** writes a text file with everything that was found, including what the user vouched for. The user name in paths, the PC name and anything that looks like a password or key are taken out. Program names and folders stay, so the user should read it before sharing.

## 15. What it stores, and where

In `%LOCALAPPDATA%\Sniffles`:

| File | What is in it |
|---|---|
| `state.json` | Last checkup, known startup programs, the startup command of Keep watch, the last clean-up, whether to hold bad downloads, fingerprints of files the user put back, and whether to stay offline |
| `ignored.json` | What the user vouched for |
| `checking.json` | Files that are blocked at this moment while Sniffles checks them. Normally it isn't there |
| `known-programs.msix` | Microsoft's list of programs, see section 7 |
| `asked.json` | Fingerprints of files the second opinion can skip for a while |
| `Vault\` | Changes made as a normal user: one `.json` per change, and a folder with what was moved |

Elsewhere:

| Place | What |
|---|---|
| `Program Files\Sniffles` | The program |
| `Program Files\Sniffles Vault` | Changes made as administrator |
| `HKCU\...\CurrentVersion\Run`, value `Sniffles` | Only while Keep watch is on |
| `HKLM\Software\Classes\*\shell\Sniffles` and `...\Directory\shell\Sniffles` | The right-click menu |
| AppContainer profile `Sniffles.LockedRoom` | A small empty folder and a registry key that Windows makes for the locked room |

If a file is damaged or missing, Sniffles starts with an empty one. `state.json` and `asked.json` are written under a temporary name and then renamed, so a crash can't leave half a file.

Debug builds use the name `Sniffles Test` for all of this. Trying things out never touches the real data. The one exception is the administrator vault, which has the same name in both. The startup entry of a Debug build goes into a registry key of its own, so it never really starts with Windows.

## 16. How Sniffles protects itself and the user

A security program is itself a target, above all when it runs as administrator.

| What could go wrong | What Sniffles does |
|---|---|
| Malware swaps `Sniffles.exe` and waits until it is started as administrator | It installs into Program Files, where normal programs can't write |
| Malware puts a fake library where Sniffles loads it | It is not a self-extracting file, because those unpack libraries into a temp folder any program can write to |
| Malware changes an undo record to get administrator rights | Administrator changes have their own vault in Program Files |
| A packed file attacks the reader | The locked room, and strict limits on its answer |
| Malware adds itself to the "I know this one" list | Serious findings can't be hidden |
| Malware puts a false list of known programs in its place | Microsoft's signature is checked each time, and a wrong list is deleted |
| Malware marks its own files as "already asked" | Files are known by their content, answers expire, and an administrator checkup ignores the list |
| Something changes between the checkup and the fix | Every fix checks again right before it starts |
| A link leads a move or delete into Windows | Paths with links are refused, and copying and deleting never go through links |
| "Show in folder" opens a network path and hands over the user's sign-in | It only opens paths on the PC's own drives and USB drives |
| Malware switches Keep watch off | The user is told, by Keep watch itself or by the next checkup |
| A wrong finding breaks the PC | Windows files are never moved, every fix asks first (except Hold bad downloads, once it is on), and all of it can be undone |

Sniffles starts **without administrator rights** and asks for them only when needed.

This is not armour. Malware that runs as the same user can close Keep watch or edit the files in `%LOCALAPPDATA%\Sniffles`. It could hide a finding that is only Worth a look, but not one that is Serious. It could also switch off Hold bad downloads.

## 17. Speed

A checkup takes about half a minute. It depends on the number of files and on the antivirus, which often looks along.

| What makes it quicker | Where |
|---|---|
| Four checks at once, slow ones first | `Scanner` |
| Folder search in two to four parallel parts, depending on the processor | `PayloadFolderCheck` |
| Three signature checks at once, and each path checked only once per checkup | `SecondOpinionCheck`, `SignatureVerifier` |
| Answers remembered by fingerprint | `AnswerMemory` |
| Fixed limits: 20 seconds, 32 MB per file, folder depth | `SecondOpinionCheck` |

Measured on one PC with version 0.9.1: Keep watch used 34 MB of memory and no processor time while nothing happened. Reading a packed file in the locked room took less than a tenth of a second.

## 18. Install, update, uninstall

**Install.** `Sniffles-0.12.0-setup.exe` (43 MB) has everything inside, also .NET. It needs 64-bit Windows 10 (version 1809 or newer) or Windows 11, and an administrator to install. The program doesn't run in the background unless Keep watch is switched on.

**Update.** Run the newer setup. It asks a running watcher to stop, replaces the program and starts the watcher again if it was on. There is no automatic update and no update notice yet.

**Uninstall.** Removes the program, the menu entries, the startup entry, `state.json`, `asked.json`, the list of programs and the locked room's profile. **Both vaults stay**, because they may hold something the user wants back. The setup says so first. `ignored.json` stays as well.

**Not signed yet.** Windows SmartScreen warns when the setup is started on another PC. A code signing certificate would solve this over time.

## 19. Build, test, release

You need the .NET 10 SDK, and Inno Setup 6 for the installer.

```powershell
dotnet run --project src/Sniffles.App     # start a debug build
dotnet test                               # run the tests
.\release.ps1                             # build, test and pack a release
.\release.ps1 -Thumbprint <certificate>   # the same, signed
```

`release.ps1` does this, and stops at the first error:

1. Builds the finished program into `publish\app`.
2. Runs all tests, with the locked room tests using that finished program.
3. Signs it, if a certificate is given.
4. Makes the setup file and prints its SHA-256.

The version number is in `Directory.Build.props`.

### Tests

Version 0.12.0 has 356 tests. In a release 345 pass and 11 are skipped, because they need more than that can give:

| Tests | Need |
|---|---|
| 9 administrator tests | A terminal as administrator. They change real services, tasks and settings that they make themselves, and clean up after |
| 1 Defender test | The same, `SNIFFLES_DEFENDER=1`, and someone to wake Defender |
| 1 test of the real list | `SNIFFLES_ONLINE=1` and the internet |
| Locked room tests | `SNIFFLES_APP` set to `publish\app`. `release.ps1` does this |
| Tests with two drives | The project and the temp folder on different drives |

All eleven that are normally skipped passed when run on their own: the nine for version 0.9.0, the Defender test for 0.9.1 and the list for 0.12.0.

The tests use **no real malware**. They use patterns, plain text files with telling names, and fake antivirus answers.

## 20. How to add a check or a fix

**A check:**

1. Make a class in `src/Sniffles.Core/Checks` that implements `ICheck`.
2. Put the decision in a separate `public static` function that takes plain values and returns a `Finding`. Then it can be tested without a PC in that state.
3. In `Run`, call `context.Count()` for each item, `context.Add()` for findings and `context.Limit()` for what you couldn't see.
4. Add it to `Scanner.AllChecks`. The window shows it by itself.
5. If it looks at things of one Windows account, set `LooksAtUser`.
6. Write tests for something bad **and** for something harmless that looks alike.

**A fix:**

1. Make a record in `src/Sniffles.Core/Fixes` that extends `Change`, with everything undo needs.
2. Add a `JsonDerivedType` line for it in `Change.cs`. Never change an existing name there, or old records can't be read.
3. `Check` must refuse if anything changed since the checkup. `Undo` must never overwrite something newer, and must do nothing if there is nothing to put back.
4. Attach it to a finding with `WithFix`.
5. Add what should show on its card to `ToCard(ChangeRecord)` in `MainWindow.xaml.cs`.
6. Test apply, undo, undo after someone else changed it, and a failure halfway.

Rules for texts: say what was seen, not "virus". Say what the user can do. Never joke in a Serious finding.

## 21. Limits, and what has not been tried

### What it can't do

- **It can't stop a program as it starts.** That needs a driver, which is why an antivirus is still needed. The one exception is a new download, for as long as the check takes.
- **It can miss clever new malware.** "Nothing wrong that I can see" means exactly that.
- **"It's the real one" is about where a file comes from.** It is the file its maker published. If the maker itself was hacked, or the program has a security hole, that doesn't show.
- **The list depends on Microsoft.** If they change its form, Sniffles goes back to "I don't know this one" until it is updated.
- **It doesn't check** drivers themselves, or the contents of extensions from a browser store.
- **It can't look inside** cab, gz and xz files, one part of a multi-part RAR, or files with a password.
- **Keep watch** only sees the desktop and download folders, on the PC's own drives. A folder that is *moved* into a folder that was already there goes unnoticed.
- **Discord.** Only the places above are checked. Code hidden inside Discord's own packed files (`.asar`) is not found.
- **Commands pasted into PowerShell or Terminal** are not seen, only those in Windows+R and the address bar.
- **Signatures are checked offline**, so a certificate that was withdrawn later still counts.
- **Malware deep inside Windows** needs an antivirus or a reset of Windows.
- **Standard Windows accounts.** If someone starts Sniffles as administrator with the password of *another* account, Windows runs it as that other account. It then sees that account's startup entries and browsers, not those of the person at the PC. Sniffles warns before it restarts, and says so at each check that this touches. A checkup without administrator rights does see the right account.

### What has not been tried for real

Parts of these are covered by tests, but the whole has not happened yet on a real PC:

- Moving a file that is in use at an actual restart
- The message that the antivirus is off, with a real antivirus switched off for that long
- The window removing a Defender exception by itself, from the button to the end. Adding, removing and undo worked with the real Defender, and so did the card that waits
- Hold bad downloads with a real browser and a real dangerous file. It was tested with harmless text files that arrive like a browser download
- Repair Discord on a Discord that was really changed. It was tested on copies of the file, and a normal Discord was recognised as normal
- The warning about the wrong account, on a PC with a standard account. Only the comparison itself was tested
- Many different PCs. Sniffles has been used on one Windows 11 PC so far, and not on Windows 10

### Needed before sharing it widely

- A code signing certificate
- A public place for the source code and the download
- A notice when there is a new version
- A few other people who try it first

## 22. Version history

| Version | What came with it |
|---|---|
| 0.3 and 0.4 | The first versions: checks, fixes with undo, quarantine, installer. Then the mascot, "I know this one", delete for good, the second opinion and the browser check |
| 0.5 | Check a file, I opened something bad, Keep watch, a simpler window |
| 0.6 | Looks inside RAR, 7z and tar; clues about who made a program; free legal choices; new look |
| 0.7 | Pasted commands; protection against bad drivers; says when Keep watch was switched off; browsers' own download folders; remembered answers; Windows tells it about changes, so no more constant looking |
| 0.8 | The locked room |
| 0.9 | Clean up; fixes for hijacked settings and hidden triggers; quarantine from other drives and at a restart; second look; warns when the antivirus is off |
| 0.9.1 | Removes Defender exceptions |
| 0.10.0 | Hold bad downloads |
| 0.11.0 | New programs can't start while they are checked; looks inside unpacked folders; the Discord check and its repair; says so when it runs as another account |
| 0.12.0 | Says if a program is the real one, with Microsoft's list; clearer answers for unknown files; a button to VirusTotal |

## 23. Words used here

| Word | Meaning |
|---|---|
| **AMSI** | The way in Windows for a program to ask the antivirus about data |
| **AppContainer** | A closed box in Windows for programs that shouldn't reach anything |
| **DNS** | Turns a website name into an address |
| **Hosts file** | A small Windows file that can send website names to other addresses |
| **Job object** | A Windows feature that puts limits on a program |
| **MSBuild** | A Microsoft tool for developers. Its project files can contain code, so malware abuses it |
| **Quarantine** | A place where a file is kept but can't start |
| **Registry** | Where Windows and programs keep their settings |
| **Scheduled task** | Something Windows starts at a set time or event |
| **Service** | A program that runs in the background without a window |
| **SHA-256** | A fingerprint of a file's content. Another content gives another fingerprint |
| **Signature** | Proof of who made a file, and that nobody changed it since |
| **SmartScreen** | The blue "Windows protected your PC" box |
| **Winlogon** | The part of Windows that handles signing in |
| **WMI** | A way to ask Windows about itself, and to make it react to events |
