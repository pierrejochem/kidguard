# KidGuard – parental controls for Windows 11 (self-hosted service)

Screen-time limits, allowed hours, app blocking and website blocking for one or more child accounts,
enforced by a SYSTEM service that standard users cannot stop, edit or uninstall. The child sees warnings
at 5 min and 1 min before lock-out. It does no keylogging or screen capture.

## FIRST: why Family Safety got disabled (check these, they apply to any tool)
1. **The child's account is an administrator.** Admins can stop any service, edit any file. Nothing helps until this is fixed (KidGuard removes the child from Administrators and keeps them out).
2. The PC has another account without a password (parent, old admin, Guest, built-in Administrator).
3. Booting around Windows: Safe Mode / Windows Recovery from the login screen, or a USB stick. Fix: BIOS/UEFI password, disable USB boot, BitLocker, `--harden-boot`.
4. Family Safety web filtering only works in Edge with a signed-in Microsoft account; other browsers, InPrivate or a local account skip it.

## Download and install (MSI)
Releases contain `KidGuard-<version>-x64.msi` and `SHA256SUMS.txt` (check the hash). The installer is **not code-signed**, so Windows SmartScreen will warn.
Run the MSI from the **parent administrator account**, enter the child account name and a parent PIN (min 6 characters). Silent: `msiexec /i KidGuard-<version>-x64.msi /qn CHILD=kid PIN=<pin>` (the PIN is a hidden property, kept out of the msiexec log, but it is visible in the process list of the elevated install step for a moment).
The MSI only deploys a setup copy to `C:\Program Files\KidGuard Setup` and runs `kidguard install` once. Removing the MSI does **not** remove KidGuard: that needs `kidguard uninstall` and the parent PIN, so Add/Remove Programs cannot be used to get around the PIN.

## Build (Windows, .NET 8 SDK)
CI: every push builds the MSI (workflow `build`); pushing a tag `vX.Y.Z` also publishes a GitHub Release. Locally: `powershell -File scripts\build-installer.ps1 -Version 1.2.3` (needs the WiX CLI, see the script header).
    powershell -ExecutionPolicy Bypass -File scripts\publish.ps1      ->  dist\kidguard.exe

## Install (in a VM first!)
1. Make sure there is a separate **parent admin account with a strong password**; the child is a **standard user**; every other account has a password.
2. From the parent account, elevated terminal:  `kidguard.exe install --child SonAccountName [--harden-boot]`
3. Defaults: weekday 120 min, weekend 180 min, allowed hours 07:00-20:30. Change with the commands below.

## Commands (elevated terminal + PIN)
    kidguard status | grant 30 | limit weekday 90 | limit sat none | window weekday 15:00-20:00
    kidguard block-app game.exe | block-site example.com | lock-now | log 50 | change-pin | uninstall
Run `kidguard help` for all. Edit policy only with these commands; hand-edits of policy.json are reverted and logged.

## Parent push notifications (ntfy)
`kidguard notify enable` creates a random secret topic and prints it once; subscribe to it in the ntfy phone app. Sent on tamper events, child requests for more time, session locked (limit reached / parent lock) and web UI logins. Messages contain only event type, child account name and time: no site names, file paths or content. Other commands: `notify disable | set-url <url> | set-token <t|none> | test` (PIN required); the web UI can only send a test. Topic and token are never shown again.
- The default server `ntfy.sh` is a **third-party relay**: anyone who knows the topic can read the messages. Use `notify set-url` with your own ntfy server (and `set-token`) for privacy.
- The child is told: `status` shows `Notifications: on` and the logon/lock notice says parents are notified.
- Blind spot: a stopped service (or an offline PC) sends nothing. Same event kind is sent at most once per 10 minutes.

## Parent notifications on the iPhone (Web Push, installed web app)
Needs iOS 16.4+, the web UI on (`web-password`, `web <port>`) and the PC reachable from the phone (same network or VPN).
1. On the PC: `kidguard web ca` (PIN) creates the private CA; `kidguard web info` prints the URL. `kidguard push enable` creates the push keys.
2. iPhone, Safari: open `https://<pc>:<port>/ca.mobileconfig`, allow the download, install it in Settings > Profile Downloaded, then enable it in Settings > General > About > Certificate Trust Settings.
3. Open `https://<pc>:<port>/` in Safari (no certificate warning now), Share > Add to Home Screen, then open KidGuard from the new icon and log in.
4. Notifications card > "Enable on this iPhone", tap Allow. Send test should show on the lock screen. The icon badge shows pending time requests and clears after you approve or deny.
5. Remove a phone from the same card (or `kidguard push list`); `kidguard push disable` removes all keys and devices. Remove the CA profile from the phone if the PC is retired.
Privacy: the push goes through Apple's push service, which sees the encrypted payload and the device endpoint but never plaintext. The message holds only event type, child account name and time (plus the pending count for the badge). Web Push and ntfy can run side by side. Same blind spot as ntfy: a stopped service or offline PC sends nothing.

## Usage statistics (what is recorded)
The service keeps a rolling 60-day history in `C:\ProgramData\KidGuard\history.json` (plus a registry mirror, restored and logged as TAMPER if edited or deleted). The collected fields are exactly:
- seconds of computer use per day
- minutes granted per day
- number of times the session was locked per day
- number of time requests per day
- seconds per app (exe file name only, top 20 per day), counted only while that app has a visible window

Never recorded: window titles, URLs, search terms, screenshots, keystrokes or any content. The child can run `kidguard usage [days]` (no PIN) to see precisely what is stored; `status` and the lock notice say "Usage statistics are recorded (time and app names only)". Parents: `usage-clear` deletes the history (PIN); the phone web UI has a Usage card (7/30 days, bars with the limit line marked, average, days over limit, top 5 apps) fed by `GET /api/report?range=7|30` behind the web session. With notifications on, a weekly digest (Sunday after 18:00: average, days over limit, top 3 app names) is pushed via ntfy. Days over limit use the current limit setting for each date.

## What makes it harder to defeat
- LocalSystem service, auto-start, restarts itself on crash; service ACL denies stop/config/delete even to administrators.
- Scheduled SYSTEM watchdog every minute restores the service, registration and exe (backup copy) if removed; service restores the watchdog.
- Runs in Safe Mode (SafeBoot registry keys).
- Data in an ACL-locked folder + registry mirror; deletion or edits are restored and logged as TAMPER in `C:\ProgramData\KidGuard\tamper.log`.
- Child is removed from Administrators within ~30 s if re-added; unknown admins are removed too (never empties the group).
- Admin-only named pipe + PBKDF2 PIN, 15-min lockout after 5 wrong tries.
- Clock tampering: day counters never roll backwards; backward/forward jumps are logged.
- Blocks apps by file name AND original file name (renamed copies); default list covers Tor, common VPNs, regedit, Process Hacker, Rufus.
- Browsers: DNS-over-HTTPS, InPrivate/Incognito and guest mode disabled by policy (applies to all users).
- Web filter: SafeSearch + YouTube restricted mode enforced by Edge/Chrome policy (and hosts mappings for Bing/Google/DuckDuckGo, IPs refreshed daily); built-in `ai` and `adult` block presets (`block-preset ai|adult on|off`); allow-only mode (`allow-only on`, `allow-site <d>`) sets URLBlocklist `*` + URLAllowlist for Edge/Chrome. All removed on uninstall.

## Honest limits
- Anyone who gets SYSTEM or a local admin token (e.g. via PsExec, a second admin account, offline boot) can still remove it. The real protection is: **child = standard user + BIOS password + BitLocker**.
- Web filter limits: browser policies are per machine (they also affect the parent); unmanaged/portable browsers and VPNs are not covered; the hosts list is exact-name only (no wildcards, presets are small and not exhaustive); Firefox has no SafeSearch policy (only DoH off / private browsing off as before); allow-only mode applies to Edge/Chrome only.
- Web blocking uses the hosts file (exact domains, no wildcards); VPN/proxy and phones are not covered. Add DNS filtering on the router for broader coverage.
- Overnight windows (e.g. 22:00-06:00) are supported. A window belongs to the day it starts on: `window mon 22:00-06:00` allows Mon 22:00 to Tue 06:00 (Tue 00:00-06:00 also checks the Monday key). `bedtime weekday 21:00-07:00` stores the inverse allowed window 07:00-21:00. Usage counters stay on the calendar day.
- Session lock = disconnect to the lock screen (apps keep running, unsaved work is kept).
- Not compiled or tested by its author yet. Test in a VM with a spare standard account before the real PC.
