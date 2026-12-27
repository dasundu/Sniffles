# Sniffles

Is your PC feeling a bit under the weather? Sniffles is a free, open-source Windows app that looks for signs of malware and risky settings, and explains what it finds in plain English.

**Scanning never changes anything.** If a finding can be fixed, you choose whether to fix it, and every fix can be undone. There is one thing it can do without asking each time, and only if you switch it on: lock away dangerous downloads.

**Privacy:** your files never leave your PC, and there is no account, no tracking and no update check. Sniffles goes online for one thing: to tell a real program from a fake, it uses Microsoft's list of known programs. Microsoft can then see which program names it looks up, and your internet address, like any website. You can switch this off on the **Check a file** page.

It does not replace an antivirus. It looks for the places malware hides and the tricks it uses to start itself, which an antivirus can miss when the files are new.

## Download

Get the setup file from the [latest release](https://github.com/dasundu/Sniffles/releases/latest). It needs 64-bit Windows 10 (version 1809 or newer) or Windows 11, and an administrator to install it.

Windows will probably say **Windows protected your PC**, because the setup isn't signed yet. If you got it from the page above, click **More info**, then **Run anyway**. To be sure it's the same file, compare its SHA-256 with the one on that page.

This is an early version. It has been used on very few PCs so far, so please [say so](https://github.com/dasundu/Sniffles/issues) if something looks wrong.

## Check a file before you open it

Most infections start with a download that isn't what it says it is: a cracked game, a "free" version of paid software, a file from a hacked friend. Drop a file or folder on the window, or right-click it and choose **Check with Sniffles**. It looks without opening anything and answers with **Good, it's the real one**, **Nothing wrong that I can see**, **I don't know this one** or **Don't open this**, and says why. It notices:

- programs dressed up as a song, film or document (`movie.mp4.exe`)
- cracks, keygens and activators, and notes that tell you to switch off your antivirus
- unsigned programs, and which website the file came from
- the same things inside zip, RAR, 7z and tar files, without unpacking them onto the disk, and files it can't look into because they have a password
- shortcuts and scripts that download or hide something
- whatever the antivirus on the PC says about it

Packed files can be made to attack the program that reads them. So Sniffles reads each one in a locked room: a second copy of itself in a Windows AppContainer, which gets that one file and nothing else. It can't open your files, go online or start programs, and it is stopped when it takes too much memory or time.

To tell a real program from a fake, it compares the file with the list of about 17,700 programs that Microsoft keeps for its installer winget. The list is downloaded and searched on your PC. Then Sniffles asks Microsoft for the details of the programs that could fit, so they can see those names, but never your file. You can switch this off on the **Check a file** page, and Sniffles stays offline.

If a file isn't known, you can also see what about 70 antivirus programs say about it on VirusTotal. That opens in your browser, after asking, and only the file's fingerprint goes there.

For cracks and pirated copies it also names a free, legal way to get the same thing done.

## Keep watch

Off until you switch it on. A small background copy then:

- looks at programs and zips as they land on the desktop, in Downloads, or in another folder your browsers download to
- looks inside a folder you unpack there
- tells you when something new starts with Windows
- warns you straight away when you run one of those "press Windows+R and paste this to prove you're not a robot" commands, and shows what to do next
- does a checkup every week, and one ten minutes after a clean-up, or after the restart that finishes it
- says so when your antivirus has been off for more than about ten minutes
- tells you if something other than you switched it off. It never puts itself back: you decide

Windows tells it when something changes, so it uses no processor time in between. It stays quiet when all is well. Stopping a program while it starts is the antivirus's job.

### Hold bad downloads

Also off until you switch it on, on the **Keep watch** page. Then a new download that would get **Don't open this** is not only reported but locked away at once, before you can open it by accident. If Sniffles is only unsure, it warns you and leaves the file alone.

While Sniffles looks, Windows won't start the new program, so you can't be too quick. That is usually over in less than a second.

Nothing is deleted. You find the file under **Changes made**, with the reason, and can put it back. Sniffles then leaves that file alone. If it was already open, Sniffles closes it and tells you what to do next.

## I opened something bad

Eight steps in the right order: internet off, passwords changed from another device, checkup, antivirus scan, warning friends and the bank, and when to reinstall Windows.

## What it checks

| Check | What it looks for |
|---|---|
| Windows protection | Antivirus, firewall, SmartScreen and admin prompts turned off; folders Defender skips; hidden file endings; no Windows update for a long time; known bad drivers allowed; Keep watch switched off by something else |
| Startup programs, scheduled tasks, services | Unsigned programs, hiding places, encoded or downloading commands |
| Running programs | Unsigned programs, and fakes using the name of a Windows program |
| Pasted commands | Commands from fake "I'm not a robot" pages, in what Windows remembers of Windows+R and File Explorer's address bar |
| Hidden program folders | A copy of MSBuild and a project file inside a data folder |
| Saved installers | Unsigned installers that use a known company's name or carry a build kit |
| Unwanted programs | Programs that often arrive with other downloads |
| Sign-in and program hijacks | Changed Winlogon settings and redirected programs |
| Hidden event triggers | WMI rules that run commands |
| Second opinion | Shows unsigned programs and scripts from the download folders, Desktop, temp and data folders to the antivirus already on the PC |
| Browsers | Extensions from outside the store, unknown search engines, start pages, doctored shortcuts (Chrome, Edge, Brave, Vivaldi, Firefox) |
| Discord | Extra code in the file Discord starts with, a favourite trick of account thieves. It can be repaired |
| Website redirects, internet settings | Hosts file, proxy and DNS |
| Forced browser extensions | Extensions installed by a policy |
| Temporary files | Space you could free up |

Results are **Serious**, **Worth a look** or a **Note**. A finding is a reason to look, not proof of malware. A check that could not see everything says so and is never shown as clean.

If you recognise something, press **I know this one** and it moves to **Things you vouched for**. It comes back if it starts to look suspicious for a new reason. Serious findings can't be hidden this way, and reports still list everything.

## Clean up

When a checkup finds something serious that I can fix, one button deals with all of it. You see the whole list first and nothing happens until you say yes. Then Sniffles:

1. stops the programs, and removes everything that starts them
2. locks their files and folders away
3. checks the whole PC again straight away, and tells you if anything came back

Each step is a change of its own, so you can undo them one by one. Things that are only **Worth a look** are never part of it. If one step fails, the others still go on and you hear what didn't work.

Some files won't let go. As administrator, Sniffles then asks Windows to move them at the next restart, before programs start. Choose Restart: with Shut down, Windows usually skips this.

## Fixes

| Fix | What it does | Undo |
|---|---|---|
| Show file endings | Makes Explorer show `.exe` and other endings, so disguises are easy to see | Hides them again |
| Remove from startup | Removes one startup entry; the program stays | Puts the same entry back |
| I've dealt with it | Takes one pasted command off Windows' list, so the warning stops. It doesn't undo what the command did | Puts it back on the list |
| Turn off task | Turns a scheduled task off, without deleting it | Turns it on again |
| Clean this shortcut | Takes the added web page or risky setting out of a browser shortcut | Puts back the same shortcut file |
| Turn off service | Stops a service and keeps it from starting; offered when it looks wrong or its file is missing | Sets it back to how it started before |
| Remove redirects | Takes only the bad names out of the hosts file | Adds those names back, keeping later edits |
| Put back to normal | Restores a sign-in or program setting that something took over | Puts the changed setting back |
| Remove trigger | Removes a hidden WMI trigger and what links it to its event | Makes the same trigger again |
| Remove exception | Takes something off the list of what Microsoft Defender doesn't look at. Only Defender can do that, so if another antivirus is in charge, Sniffles waits while you switch on Periodic scanning for a moment | Puts it back on the list |
| Quarantine | Closes the program and moves its file, folder or saved installer to a safe place; only offered for serious findings | Moves it back |

Every fix asks first, checks that nothing changed since the scan, and saves how to undo it before it starts. Undo never overwrites something newer. Windows files (except saved copies of installers), Store apps, and folders that also hold your other programs or files are never moved.

Changes are listed under **Changes made**. Quarantined items also have **Delete for good** there, the one button that can't be undone. Normal changes are kept in `%LOCALAPPDATA%\Sniffles\Vault`. Changes made as administrator are kept in `Program Files\Sniffles Vault`, where other programs can't tamper with them.

## Install

Run `Sniffles-<version>-setup.exe`. It works on 64-bit Windows 10 and 11 and brings everything it needs. It installs into Program Files so that other programs can't tamper with it, and it never starts by itself unless you switch on **Keep watch**. Uninstalling leaves the quarantine folders alone.

## Build it

Needs the .NET 10 SDK, and Inno Setup 6 for the installer.

```powershell
dotnet run --project src/Sniffles.App     # --light or --dark to force a look
dotnet test                               # set SNIFFLES_APP to publish\app to test the locked room too; from an administrator terminal, this also tests administrator fixes
                                          # with SNIFFLES_DEFENDER=1 too: removing a Defender exception (switch Periodic scanning on when it waits)
.\release.ps1                             # builds, tests, then makes publish\Sniffles-<version>-setup.exe
.\release.ps1 -Thumbprint <certificate>   # the same, signed (needs signtool from the Windows SDK)
```

`Sniffles.exe --report report.txt` scans without a window and writes a report. `--check <path>` opens with that file checked, and `--watch` is the background copy.

Debug builds keep their data under the name "Sniffles Test", so trying things out never touches the Sniffles you really use. `--offscreen` opens the windows where nobody sees them, for automatic tests.

The mascot and the app icon are the same drawing. After changing `Mascot.cs`, run `dotnet run --project tools/IconMaker src/Sniffles.App/Sniffles.ico`.

Without administrator rights some places are hidden. Use **Restart as administrator** in the app for a full scan.

## Reports

A saved report has your user name, PC name and anything that looks like a password or key taken out. Read it before you share it: program names and folders are still there.

## Known limits

- "The real one" means it's exactly the file its maker published. If the maker itself was hacked, that doesn't show.
- **Check a file** looks for warning signs. A clever new malware file without any of them gets "Nothing wrong that I can see".
- The locked room needs Sniffles to be installed in Program Files. Started from another folder, it reads packed files without it, and as administrator not at all.
- It can't look inside cab, gz and xz files, or into one part of a multi-part RAR.
- "A clue" about who made an unsigned program is only that: malware can copy signed files next to itself and write any company name. A clue never makes a finding less serious.
- **Keep watch** only watches the desktop and the folders browsers download to, on the PC's own drives, and can't stop a program as it starts.
- **Hold bad downloads** can only keep programs from starting while it looks, not scripts such as `.vbs`, `.msi` files, or files in a folder you just unpacked. Those need a moment. From a folder it takes the dangerous files, not the whole folder. A file over 1 GB on another drive than Windows is only reported, because it would have to be copied.
- Malware that runs as you can close Keep watch, or change what it remembers. It then says so if it can, but it isn't armour.
- Commands pasted into PowerShell or Terminal, instead of Windows+R or the address bar, are not seen.
- To save time, the second opinion remembers files the antivirus had nothing against, by a fingerprint of their content: one day for files that just arrived, a week for older ones. A checkup as administrator asks about every file again.
- The second opinion is only as good as the antivirus on the PC. "Nothing known" doesn't mean safe, and a paused antivirus doesn't answer. Some antivirus programs check files online, depending on their own settings.
- Browser extensions and search engines are reported, not removed: browsers undo changes that other programs make to them.
- Signatures are checked offline, so a certificate that was revoked later still counts as valid.
- If you use a standard Windows account and someone else types their password for **Restart as administrator**, Sniffles runs as them. It says so, and you should also do the checkup the normal way.
- Drivers themselves and the contents of browser extensions from a store are not checked.
- Hidden program folders are searched six levels deep.
- Only things on the same drive as Windows can be moved at a restart. On another drive, restart and try again straight away.
- Between "move it at the restart" and the restart itself, a program that is still running could put something else in that place. So restart soon.
- Links inside a quarantined folder from another drive are left out, and don't come back with undo. What they point to is never touched.
- Clean up handles what a checkup can see. Malware deep inside Windows needs an antivirus, or a reset of Windows.
- The installer isn't signed yet, so Windows SmartScreen warns about it.

## Layout

How everything works inside is in [docs/TECHNICAL.md](docs/TECHNICAL.md).

- `src/Sniffles.Core`: the checks. Each one is an `ICheck`; the decision rules are plain functions with tests.
- `src/Sniffles.Core/LockedRoom.cs`, `PackedReader.cs`: reading packed files where they can do no harm.
- `src/Sniffles.Core/Fixes`: the only code that changes the PC. Each fix is a `Change`; `Vault` applies and undoes them.
- `src/Sniffles.Core/CleanUp.cs`: which fixes "Clean up" does, and in which order.
- `src/Sniffles.Core/Holding.cs`, `StartBlock.cs`: locking away dangerous downloads, and keeping them from starting meanwhile.
- `src/Sniffles.Core/RealOrNot.cs`, `InstallerList.cs`, `InstallerIndex.cs`: comparing programs with Microsoft's list.
- `src/Sniffles.Core/FolderBatches.cs`: collecting the files of an unpacked folder.
- `src/Sniffles.App`: the window (WPF). All colours are in `Palette.cs`, all button styles in `App.xaml`.
- `installer`, `release.ps1`: the version for other people.
- `tests/Sniffles.Tests`: includes the patterns of a real PavinLoader infection.
