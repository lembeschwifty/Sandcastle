# Non-browser UI — plan (terminal UI, `sandcastle tui`)

The web console (`sandcastle ui`) needs a browser. The owner wants a plan
for a UI that is **not browser-based**: a terminal UI (TUI) built on the
Python stdlib `curses` module — zero new dependencies (ADR-001 holds),
works over plain ssh (which is also how you reach a remote host's console),
and is the natural fit for agents that drive a terminal.

## Scope

A single command, `sandcastle tui [--spec sandcastle.json]`, rendering the
same jobs as the web dashboard:

- Dashboard: lockdown status, probe list (PASS/WARN/FAIL/DEGRADED), GPU
  state, VM card (running/pid/kvm/ssh command), recent runs
- Spec editor: form fields with validation before save (same Spec rules)
- Run console: command input, live-ish output (poll), exit code display
- VM view: start/stop/status buttons + **the serial console inline**
  (attach in-terminal; Ctrl-] detaches) + the ssh command to copy
- Reports: network-attempt summary table + advice
- Fetch gate: tool/packages/approver form, cache status, verify

## Key decisions

1. **stdlib curses only.** No third-party TUI lib (ADR-001). Layout:
   header bar, left nav (or top tabs), main pane, status/footer bar.
   Colors via curses color pairs matching the web palette (amber/emerald/
   red on dark).
2. **Same backend, new frontend.** All actions call the same functions the
   CLI and webui use (`sandcastle.vm`, `depcache`, `report`, `Spec`, and
   `cli run` via subprocess for sandboxed runs — never a shell). The TUI is
   a thin view layer; no behavior forks. The webui's VM console session
   logic (VmConsoleSession) is reused for the inline VM console.
3. **Input model:** keyboard-driven (arrow keys/Tab to move, Enter to
   activate, `q` to quit, `1-6` to switch views). Mouse optional via
   curses mouse events where available. The VM console view is a raw
   passthrough: keystrokes go to the console socket, output renders live;
   Ctrl-] detaches.
4. **Resize handling:** KEY_RESIZE redraws; minimum sane size ~80x24,
   below that show a "terminal too small" notice instead of crashing.
5. **Non-tty safety:** if stdout is not a tty (agent piping), refuse with a
   clean one-line error and point at the CLI commands (exit 2) — never a
   curses traceback. `--batch` mode later for agents: `sandcastle tui
   --batch vm status` style non-interactive queries (plain stdout).
6. **Packaging:** curses is stdlib and already bundled by PyInstaller on
   Linux; on Windows, curses is NOT in the stdlib — the Windows exe's
   `tui` command fails fast with a clean message (the webui remains the
   Windows UI). Alternatively vendor `windows-curses` — but that is a
   third-party download → ADR-007 gate; decision deferred to the owner.
7. **Mobile:** a phone over ssh into the host gets the full TUI — this is
   the mobile story for the non-browser UI (no responsive-CSS needed).

## Milestones

1. Skeleton: `sandcastle tui` boots, nav between empty views, `q` quits,
   non-tty refusal; unit tests for the layout/state logic with a fake screen
2. Dashboard + probes view (read-only data, refresh key)
3. Run console view (subprocess run, output pane, poll)
4. VM view: start/stop/status + inline console attach (reuse
   VmConsoleSession) + ssh command line
5. Spec editor + reports + fetch gate views
6. CI: smoke the tui in a pty (e.g. `script -c`) on ubuntu; Windows exe
   asserts the clean "tui is Linux-only" error
7. Docs: README section, screenshot (asciinema), ADR-015 on acceptance

## Risks

- curses quirks per terminal (TERM=xterm vs screen vs tmux): keep to
  basic curses, test in tmux and over ssh
- the frozen exe + curses: verify in the smoke test (pty run)
- Windows: stdlib has no curses → clean fail-fast until/unless a gated
  windows-curses wheel is approved
