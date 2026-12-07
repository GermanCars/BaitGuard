# BaitGuard

**Bait files that catch malware on Windows.**

BaitGuard plants folders full of *fake* passwords around your PC: a `passwords.txt`, a browser password export, a crypto wallet recovery phrase, bank details and a KeePass database. None of it is real. You never touch these files, so anything that does is suspicious. Password stealers and ransomware go looking for exactly this kind of file.

When a program opens a bait file, BaitGuard:

1. **freezes** it instantly (suspends every thread),
2. **kills** it and any programs it started,
3. **quarantines** its program file and has Microsoft Defender scan it (unless it's a Windows file or properly signed),
4. shows you a **warning** and writes the details to a log.

> [!NOTE]
> **This project is fully vibecoded.** It was written by an AI (Claude) from a plain-English idea, tested on one Windows 11 PC, and has not been reviewed by a security professional. Read the safety section below and decide for yourself. Issues and pull requests are welcome.

## Install

1. Click the green **Code** button > **Download ZIP**, and extract it somewhere permanent (for example `Documents\BaitGuard`).
2. Double-click **`Install.cmd`** and click **Yes** when Windows asks for admin rights.
3. Wait a few seconds. It runs a self-test at the end and should say **`PASS`**.

That's it. It starts on its own every time you log in.

| File | What it does |
| --- | --- |
| `Install.cmd` | Plants the baits, starts the watcher, runs the self-test |
| `Status.cmd` | Shows the bait folders, whether the watcher is running, and the latest log |
| `Uninstall.cmd` | Removes everything BaitGuard added |

If Windows SmartScreen says "Windows protected your PC", click **More info > Run anyway**. It shows that for any downloaded script that isn't from a big publisher.

Prefer PowerShell? `.\BaitGuard.ps1 Install`, `Status`, `Test` or `Uninstall`.

## Is it safe?

Here's exactly what it does, so you don't have to take anyone's word for it:

- **It's one readable file.** All the logic is in [`BaitGuard.ps1`](BaitGuard.ps1), about 440 lines of commented PowerShell. The `.cmd` files are one line each and just run it.
- **It never connects to the internet.** It downloads nothing and sends nothing anywhere. The only outside program it starts is Windows Defender's own scanner, `MpCmdRun.exe`, on a quarantined file.
- **The bait data is random.** Passwords, usernames and numbers are made up fresh on install. Nothing about you goes in them.
- **It deletes nothing of yours.** Quarantine *moves* the suspicious program file into `C:\ProgramData\BaitGuard\Quarantine` and logs where it came from, so you can put it back.
- **It won't break Windows.** Core Windows processes (`svchost`, `lsass`, `csrss` and so on) are never frozen or killed; they only trigger a warning. Windows files and programs with a valid signature are killed but never moved.
- **It ignores your normal tools.** File Explorer, Windows Search, Microsoft Defender and OneDrive can touch the baits without being stopped.
- **Uninstall undoes everything.** It removes the bait folders and the startup task, and puts the Windows audit setting back to how it was.

### What it changes on your PC

| Change | Why |
| --- | --- |
| Bait folders whose names start with `!`: on your Desktop, in Documents, Downloads, Pictures, AppData and Public Documents, and at the root of each drive (for example `C:\!Backup`) | The bait. The `!` makes them sort first, so file-encrypting ransomware tends to hit them early. |
| Turns on Windows' **"Audit File System"** setting, and sets file-access logging on the bait folders only | This is how Windows tells BaitGuard which program opened a bait file. |
| A scheduled task called **"BaitGuard Monitor"** that runs at logon with admin rights | Keeps the watcher running. Admin rights let it read the Security log and stop programs. |
| `C:\ProgramData\BaitGuard` (script copy, settings, log, quarantine) | Locked so only administrators can change it, so the admin task can't be hijacked. |

## Things to know

- **Don't open the bait files yourself.** Whatever opens them gets closed, including Notepad. That's working as designed.
- **It's an extra tripwire, not an antivirus.** Keep Windows Defender (or your antivirus) on.
- **It reacts within about a second, not before the file opens.** A password stealer gets stopped right after it reads its first bait. Ransomware may scramble a few bait files before it's stopped, which is what they're there for.
- **Malware that already has admin rights can shut BaitGuard down.** Nothing that runs as a normal program can fully protect against that.
- **Backup or sync tools other than OneDrive may trip it.** If you use one, add its `.exe` name to `$AllowedProcesses` at the top of `BaitGuard.ps1` and run Install again.
- **Validly signed malware gets killed but not quarantined.** This is rare, but it happens.

## How it works

On install, BaitGuard adds an audit rule to each bait folder (Everyone: read, write, delete, files only) and turns on Windows' "File System" audit category. Windows then writes Security event **4663** every time any process opens a bait file. The event names the process ID and its program path.

The monitor subscribes to new 4663 events using `EventLogWatcher`. For each event on a bait file from a program that isn't allowed, it calls `NtSuspendProcess`, then `taskkill /T /F`. It checks the program's Authenticode signature, moves unsigned programs outside `C:\Windows` to quarantine, and starts a Defender custom scan on them.

## Restoring a quarantined file

If BaitGuard stopped something you trust, look in `C:\ProgramData\BaitGuard\BaitGuard.log` for the `BLOCKED` line. It shows the original path. Move the file from `C:\ProgramData\BaitGuard\Quarantine` back there (as admin) and remove the `.quarantine` ending from the name. Then add the program to `$AllowedProcesses`.

## Requirements

Windows 10 or 11 (Home works) with the built-in Windows PowerShell 5.1. Nothing else to install.

## License

[MIT](LICENSE). Use at your own risk.
