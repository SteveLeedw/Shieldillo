# Changelog

Short notes per version. Shieldillo was called Svalinn up to 0.5.0. All versions so far are pre-releases.

## Unreleased
- Self-test: on a PC whose AMSI refuses scan requests (antivirus real-time protection off, for example a server or a virtual machine), the AMSI checks are reported as skipped instead of failed.
- Every commit is now built by GitHub Actions, self-tested there and scanned on demand with Microsoft Defender.

## 0.19.2
- Fixed: the score ring was hidden on the English Overview page because the headline was too long. The headline now shortens to fit and the ring always shows.
- `--ui-check` now reports a hidden score ring or a headline that overlaps it.

## 0.19.1
- Feedback can be sent through a survey page: **Open feedback page** copies the text and opens the page set in `config\feedback-to.txt`.
- The copied text is trimmed to 20,000 characters (oldest usage-log lines first) so it fits in a form field.

## 0.19.0
- Local usage log (pages opened, buttons pressed, scan times and counts; no file names, folders, user name, PC name or found numbers). It is only ever included in the feedback text, and can be turned off on the Environment page.

## 0.18.0
- Feedback preview: the full text is shown before anything is saved or copied.
- `--ui-check`: renders every page in both languages, optionally at a simulated display scale, and reports clipped text and overlapping controls.

## 0.17.0
- Real-time watch no longer drops changes silently when the queue overflows or Windows reports missed notifications; it says what it could not check.
- A file that changes again while it is being checked is checked again.

## 0.16.x
- Every finding shows how it is handled: fixed automatically, changed by hand, or review only.
- **Review one by one**: what it is, what is recommended, what changes if you fix it.
- Undoing something in the Undo center is reflected on the Overview page at once.

## 0.15.0
- "Not personal data" marking for files that match the number rules but are not real personal data.
- Feedback file, English UI pass, long-run (soak) test.

## 0.14.0
- Undo center: quarantined files, disabled startup entries, changed PC settings and allow-list entries in one list, each with an undo.
- Before a fix is applied, the program shows what will change.

## 0.13.x
- Optional file-read auditing (Windows security log event 4663) to see which program read a file that contains personal data. No drivers and no hooks.
- Harmless antivirus test strings no longer create "threat found" records of their own.

## 0.12.0
- Traces left just before a file can leave the PC: files picked in a file-open dialog of a browser, messenger or mail program, and clipboard copies.

## 0.11.0
- Move log for files that contain personal data (created, copied, moved, renamed, deleted), matched by content hash.
- Incident grouping: scattered signals are tied into one incident.

## 0.10.0
- Personal data scan: resident, alien and social security numbers, driver's licence, passport, card, bank account and routing numbers, business registration numbers, phone numbers and e-mail addresses, validated with their public check rules.
- Reads txt (UTF-8, UTF-16, CP949), docx, xlsx, pptx, hwpx, odt, hwp, pdf and zip.

## 0.9.0
- Event log checks: cleared logs, newly installed services, failed logons, Microsoft Defender detections, PowerShell script-block warnings.
- Optional hash reputation lookup (off by default; runs only when you press the button and confirm).

## 0.6.0 – 0.8.x
- Renamed to Shieldillo, new design, Korean and English UI, window sizing and restore-point fixes.

## 0.1.0 – 0.5.0 (Svalinn)
- File scan with heuristics and signature checks, startup entries, PC settings audit, quarantine, allow list, fix and undo for PC settings.
