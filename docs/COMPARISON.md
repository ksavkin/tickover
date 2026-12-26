# Quota monitor comparison

**26 December 2026.** The competitor notes below come from the pinned README
revisions linked in each row. Tickover's notes come from the current
[README](../README.md).

## Facts from the cited READMEs

| Project | Documented capabilities |
|---|---|
| [Tickover](../README.md) | Rust + Slint for macOS and Windows. Providers are declarative TOML files. Opt-in conditional pings can target a provider or named windows and run when a reset window is empty. The meter includes projections, local token history, offline reports with masking, and a tray that shows the first two providers by order. No notifications. |
| [CodexBar](https://github.com/steipete/CodexBar/blob/4fe80b9893462a85ea3a472f76afdcba2d913a27/README.md) | macOS 14+ menu-bar app with merged icons and highest-usage auto-selection. It records quota burndown and compares it with an even-use guide, including capture time. Provider incident badges and optional quota notifications are documented. |
| [ClaudeBar](https://github.com/tddworks/ClaudeBar/blob/e27f09fcf027ce5b9e62a18e46bb55a56a90d359/README.md) | macOS menu-bar app that forecasts whether quota lasts to reset, supports up to three menu providers, and documents pace-aware colors plus High Contrast. |
| [usage](https://github.com/aqua5230/usage/blob/950b8cbae3e5bd6b29b165e82450ec335f913873/README.md) | macOS 12+ and Windows 10/11. Its README says the auto-start 5-hour timer is opt-in and sends a tiny message to start the next window. Notifications include adjustable thresholds and recovery. Four or more cards switch to compact layout. Offline HTML/CSV/PNG exports can mask data. |
| [AI Usage](https://github.com/burakgon/ai-usage-menubar/blob/8bb56860c05fddb0200d60d2e9c43ef33b3e67a2/README.md) | Mac menu-bar app. Users choose visible limits and whether to show left or used. Refresh failures leave readings visible but marked stale. It estimates session depletion and is read-only. |

## Task-focused takeaways for Tickover

- **Keep a fresh window ready.** Make Tickover's condition-based, named-target
  pings the headline distinction, while acknowledging that `usage` also
  documents an opt-in auto-start timer. Keep the reset-and-empty rule and
  one-ping-per-window behavior explicit.
- **Know whether work will fit.** Keep projections and local history prominent.
  CodexBar's captured burndown/even-use view, ClaudeBar's forecast and
  pace-aware colors, and AI Usage's session-depletion estimate show useful
  ways to present the same decision.
- **Choose what reaches the tray.** Tickover's deterministic first-two-by-order
  rule is simple and predictable. The neighboring apps document merged icons,
  up-to-three-provider menus, compact cards, or selectable limits. A future
  selection control would be a focused usability improvement.
- **Review or share later.** Keep the local, offline report path and masking
  easy to find. Tickover already exports CSV from Breakdown. Its `--mask`
  option makes a shareable HTML file with project names replaced, while the
  report's Mask projects switch is screen-only. `usage` documents HTML, CSV,
  and PNG exports, which sets a useful bar for future report work without
  changing Tickover's local-first model.
- **Stay quiet or be alerted.** Tickover documents no notifications. If that
  changes, `usage`'s adjustable thresholds and recovery states are clear
  patterns to evaluate. CodexBar documents optional session quota
  notifications and upcoming reset warnings.
