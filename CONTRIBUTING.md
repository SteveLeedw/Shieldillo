# Contributing

Thank you for looking. Shieldillo is a pre-release, and the most useful help right now is **trying it and saying what was confusing or wrong**.

## Ways to help

- **Try it and report.** Use the issue forms: bug, wrong finding, "my antivirus blocked it", idea. Korean or English.
- **Read the code and question it.** This is a security tool. If something looks unsafe, sloppy or surprising, open an issue. "Why does it do X?" is a welcome issue.
- **Small fixes.** Typos, a wrong English string, a rule that flags a well-known program by mistake: a pull request is fine without asking first.
- **Larger changes.** Open an issue first so we can agree on the direction.

## Ground rules for code

These are what the project promises its users, so changes have to keep them:

- Scans only read. A change happens only when the user presses a button, and it can be undone.
- Nothing is sent anywhere by itself. No telemetry.
- No drivers, no hooking or injection, no hidden PowerShell, no self-protection tricks.
- Found personal data is never stored or shown unmasked.
- No third-party packages. It has to build with the `csc.exe` that ships with Windows (C# 5).

## Build and test

```bat
build.cmd
selftest.cmd
ui-check.cmd
```

`selftest.cmd` must end with `실패 0` (0 failed). If you add a rule or a check, add a test next to the existing ones in `src/App/SelfTest*.cs`.

UI text is written in Korean in the code and translated in `src/Core/I18n.Strings.cs`. If you add or change a string, add the English there; `ui-check.cmd` lists untranslated text.

## Reporting a security problem in Shieldillo itself

Please use GitHub's **Report a vulnerability** on the Security tab instead of a public issue.
