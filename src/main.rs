// Tickover — meters Codex, Claude, Grok, Antigravity and GitHub Copilot from
// the menu bar / system tray.
//
// No console window on Windows release builds.
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod autostart;
mod config;
mod diag;
mod platform;
#[cfg(feature = "history")]
mod stats_cli;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::ToSocketAddrs;
use std::rc::Rc;
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use slint::{
    ComponentHandle, Model, ModelRc, PhysicalPosition, SharedString, Timer, TimerMode, VecModel,
};
use tickover::menubar;
#[cfg(test)]
use tickover::model::ReadingObservation;
use tickover::model::{Balance, BalanceAmount, ProviderReading, Role, TokenRenewal, Window};
use tickover::plugin::auth;
use tickover::plugin::manifest::{self, EngineKind, PluginManifest};
use tickover::plugin::registry::{
    self, RegistryEntry, RegistryIndex, RegistryPluginState, TrustDisclosure,
};
use tickover::plugin::signature;
use tickover::plugin::{
    engine_http, engine_logfile, https_host, is_invisible_or_directional, push_host, scheduler,
    seed, substitute_options, surface_reading_id, throttle, time as plugin_time, write_via_temp,
};

use tray_icon::{
    menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem},
    MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

slint::include_modules!();

type Anchor = Rc<RefCell<Option<(f64, f64, f64, f64)>>>;
/// Every loaded plugin manifest (regardless of its per-plugin enable state —
/// that gates fetch/readings, not membership, so a disabled plugin still shows
/// in the manager and can be re-enabled), already sorted by `order` (ties by
/// `id` — see `plugin::manifest::load_dir`). Wrapped in a `RefCell` so the
/// settings sheet's "Reset plugins" can reload the manifest set live.
type Plugins = Rc<RefCell<Vec<PluginManifest>>>;
/// The latest fetch result per plugin id — NOT per reading id, so a
/// multi-surface plugin's whole `engine::fetch` result lands (and is
/// replaced) atomically. [`readings`] flattens this into the ordered,
/// filtered list every UI consumer reads.
type PluginCache = Rc<RefCell<HashMap<String, Vec<ProviderReading>>>>;
/// Plugin ids with a background fetch currently in flight (dedup so a slow
/// provider doesn't pile up redundant threads).
type Fetching = Rc<RefCell<HashMap<String, InFlight>>>;

/// `Child` handles for the fire-and-forget helper processes this app spawns
/// (the file manager, a text editor — see `open_in_file_manager` and
/// `open_in_text_editor`) and never otherwise needs again. `Child::drop`
/// does not `wait()` on the process it owns, so simply discarding the value
/// `.spawn()` returns leaves an exited child as a zombie for as long as this
/// app keeps running; kept here instead, and reaped a `try_wait()` at a
/// time in the fast timer, so each one is cleaned up without ever blocking
/// the UI thread on it.
type SpawnedHelpers = Rc<RefCell<Vec<std::process::Child>>>;

/// One fetch this app is still waiting on.
///
/// A fetch that *panics* is covered by [`FetchGuard`], and one that never
/// starts by the spawn check — but one that **hangs** was covered by nothing.
/// Its plugin stayed marked in-flight for the life of the process and was
/// never polled again: the row simply stopped changing, with no error to show
/// for it. A thread cannot be killed, so past [`FETCH_PATIENCE`] this app says
/// so once (`stall_logged`) and keeps waiting rather than starting a second
/// thread beside the first — see [`Admission::Stalled`] for why a second
/// thread is a cost, not a fix. Whenever the original fetch does eventually
/// answer, its generation still matches (nothing ever replaced it), so the
/// result lands exactly as if it had never been slow at all.
#[derive(Debug, Clone, Copy)]
struct InFlight {
    generation: u64,
    started: Instant,
    /// Whether the "still running" line below has already been logged for
    /// this fetch. Set the first time [`spawn_plugin_fetch`] is asked to
    /// start this plugin again and finds it still outstanding past
    /// `FETCH_PATIENCE`, checked on every such ask after — those asks come
    /// from whatever next triggers a fetch (the plugin's own `refresh_secs`,
    /// the panel opening, a manual refresh), not from a fixed one-second
    /// cadence — a fetch that never finishes earns one line total, not one
    /// per ask for the rest of the process's life.
    stall_logged: bool,
}

/// How long a single fetch may be outstanding before this app calls it out as
/// unusually slow.
///
/// Generous on purpose. A healthy fetch is a couple of HTTP requests with
/// their own timeouts, so seconds; but a credential step can legitimately sit
/// for a long time waiting for a user to answer an OS keychain prompt, and a
/// log-file engine's walk can legitimately take a while over a large enough
/// directory — calling either out too eagerly would be crying wolf on every
/// refresh instead of naming a row that has genuinely gone quiet.
const FETCH_PATIENCE: Duration = Duration::from_secs(600);

/// What to do about a fetch asked for while one may already be in flight.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    /// Nothing is in flight for this plugin.
    Start,
    /// One is, and it is still within its time.
    Wait,
    /// One is, and it has outstayed [`FETCH_PATIENCE`] — still not replaced.
    /// A thread cannot be killed, so "replacing" a stalled fetch used to
    /// mean starting a second thread *beside* the first, not instead of it —
    /// for a log-file engine's own walk, a second one over the same
    /// directory while the first is still walking it, spawned again every
    /// `FETCH_PATIENCE` for as long as the plugin stays stuck. Treated the
    /// same as [`Self::Wait`] by every caller now; kept as its own variant
    /// only because it is worth telling the operator about once (see
    /// `InFlight::stall_logged`), which `Wait` never is.
    Stalled,
}

/// Decide by how long the outstanding fetch (if any) has been running.
fn admit_fetch(in_flight_for: Option<Duration>, patience: Duration) -> Admission {
    match in_flight_for {
        None => Admission::Start,
        Some(elapsed) if elapsed < patience => Admission::Wait,
        Some(_) => Admission::Stalled,
    }
}

/// Whether a fetch result belongs to the fetch this app is currently waiting
/// on. A result from an abandoned one must not clear the in-flight mark of its
/// replacement, nor overwrite that replacement's newer reading with an older.
fn result_is_current(in_flight: Option<InFlight>, generation: u64) -> bool {
    in_flight.is_some_and(|f| f.generation == generation)
}

/// Generation of the next fetch. Global rather than per-plugin: it only has to
/// be unique, and a single counter is the smallest thing that is.
static FETCH_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_fetch_generation() -> u64 {
    FETCH_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}
type Providers = Rc<VecModel<ProviderData>>;
/// Persistent per-provider window models, keyed by reading id, living across
/// refreshes alongside [`Providers`]. Reusing the same inner `VecModel` (by
/// `Rc` identity) whenever a provider's row is structurally stable (same
/// reading id and window count) keeps the Slint `for w in data.windows`
/// repeater from re-creating its `ConsoleRow`s every tick — so the bar's
/// hover tooltip and its width/x animations survive the one-second refresh
/// instead of flickering/snapping. See [`refresh_model`]/[`reconcile_window_model`].
type WindowModels = Rc<RefCell<HashMap<String, WindowModel>>>;

/// One provider's persisted window rows, with the identity of each row beside
/// them.
///
/// The keys are carried here because [`WindowData`] is a Slint struct with no
/// room for one — it is what the panel draws, not what the reader knows. Without
/// them the reconciler can only compare row *counts*, which is the check that
/// let one row's label survive over another row's numbers.
struct WindowModel {
    model: Rc<VecModel<WindowData>>,
    keys: Vec<String>,
}

/// Persistent per-provider balance models, the balance row's own mirror of
/// [`WindowModels`] — a second map rather than a shared one, because a
/// balance and a window are reconciled by different identities
/// (`Balance::key` vs `Window::key`) and go stale on different schedules: a
/// window's row survives its provider going quiet via the seen-window TTL, a
/// balance's has no such hysteresis (see [`balance_rows`]) and simply stops
/// being emitted the moment the provider stops stating it. Folding the two
/// together would make one kind's staleness rule leak into the other's.
type BalanceModels = Rc<RefCell<HashMap<String, BalanceModel>>>;

/// One provider's persisted balance rows, with the identity of each row
/// beside them — [`WindowModel`]'s counterpart, for the same reason: a
/// `BalanceData` carries no key of its own, so without this the reconciler
/// could only compare row *counts*.
struct BalanceModel {
    model: Rc<VecModel<BalanceData>>,
    keys: Vec<String>,
}

/// The UI-side handle to the history store: a reopened-after-each-scan
/// snapshot the refresh path reads for the quota-projection hatch and the
/// Activity card. Scanning itself runs on a worker thread against its own
/// store instance — this one is only ever read. `()` in a build without the
/// feature, so the refresh signatures below stay uniform either way.
#[cfg(feature = "history")]
type HistoryShared = Rc<RefCell<Option<tickover::history::store::HistoryStore>>>;
#[cfg(not(feature = "history"))]
type HistoryShared = ();

/// `quota_projection`'s per-tick memo: `(provider id, window start unix) →
/// tokens spent since then`, so a tick that asks the same open window's
/// burn for every plugin fetch it draws only touches the store once per
/// window rather than once per ask. Keyed on tokens alone, not on tokens
/// paired with hours elapsed — the hours half is cheap and depends on `now`,
/// which moves every tick, so it is always recomputed fresh rather than
/// cached alongside a figure that wouldn't need to be. Cleared whenever the
/// answer could change: a new store snapshot, or the enabled plugin set.
/// `()` in a build without the feature, matching [`HistoryShared`].
#[cfg(feature = "history")]
type ProjectionCache = Rc<RefCell<HashMap<(String, u64), Option<u64>>>>;
#[cfg(not(feature = "history"))]
type ProjectionCache = ();

/// The scan-worker's plumbing: a sender it reports each commit on, and a
/// busy flag so a slow scan is never stacked with a second one (the same
/// one-thread-at-a-time rule [`Fetching`] gives provider fetches — the
/// scanner walks provider directories, and two concurrent walks double the
/// IO for nothing). The channel carries the freshly scanned store itself,
/// not a bare notification — the worker already holds the exact snapshot a
/// reopen would produce, so handing it over directly is what keeps the UI
/// thread from ever parsing `days.jsonl` again after startup.
#[cfg(feature = "history")]
#[derive(Clone)]
struct HistoryIo {
    tx: mpsc::Sender<tickover::history::store::HistoryStore>,
    busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
#[cfg(not(feature = "history"))]
#[derive(Clone)]
struct HistoryIo;
/// The plugin-manager rows shown in the settings sheet, one per loaded
/// manifest (rebuilt from config on every relevant change).
type PluginRows = Rc<VecModel<PluginRow>>;
// The native status item is created after Slint's event loop begins. macOS
// does not reliably register a status item created before winit is running.
type TraySlot = Rc<RefCell<Option<Rc<TrayIcon>>>>;

/// The "AVAILABLE FROM REGISTRY" rows shown in the settings sheet — every
/// registry-listed plugin the last successful "Check updates" found is *not*
/// installed locally (see [`RegistryPluginState::New`]).
type RegistryRows = Rc<VecModel<RegistryPluginRow>>;
/// The last successfully-fetched-and-parsed `index.toml`, cached so
/// Install/Update can resolve a [`RegistryEntry`] by id without re-fetching
/// it. `None` until the first successful "Check updates"; a later network or
/// parse *failure* deliberately leaves a previously-cached index in place
/// (see `apply_registry_check`) rather than throwing away otherwise-still-
/// valid install/update targets over a transient blip.
type RegistryIndexCache = Rc<RefCell<Option<RegistryIndex>>>;
/// Registry plugin ids with an install/update fetch+verify currently in
/// flight — dedups a double-click the same way [`Fetching`] dedups a plugin
/// data fetch.
type RegistryBusy = Rc<RefCell<HashSet<String>>>;

/// The one official registry index that "Check updates" points at: the raw
/// `plugins/index.toml` of this app's own repository, fetched over HTTPS —
/// the registry is not a separate project, so "official" and "built from
/// this source tree" are the same claim. See `docs/PLUGIN-ARCHITECTURE.md`'s
/// "Transport" section.
const DEFAULT_REGISTRY_URL: &str =
    "https://raw.githubusercontent.com/ksavkin/tickover/main/plugins/index.toml";

fn ss(s: impl AsRef<str>) -> SharedString {
    SharedString::from(s.as_ref())
}

fn mono_family() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(target_os = "windows") {
        "Consolas"
    } else {
        "monospace"
    }
}

/// What the "put the figures next to the clock" toggle is called.
///
/// The place has a different name on each platform, and — since
/// `menubar::render_badge` — a different shape too: macOS gets a wide pill
/// standing in for the status item's title, Windows gets bars inside the
/// notification icon itself. Calling the Windows one "menu bar" names
/// something that platform does not have, next to a switch whose effect is
/// somewhere the user then has to find.
fn menu_bar_text_label() -> &'static str {
    if cfg!(target_os = "windows") {
        "Show stats in the tray icon"
    } else {
        "Show stats in menu bar"
    }
}

/// The `Rc`-backed state nearly every settings-sheet, registry and timer
/// callback below either reads or writes. Built once in `main`, right
/// before the first of them is wired up, so each call site opens with a
/// single `let ctx = ctx.clone();` rather than individually pulling
/// anywhere from three to a dozen of the same names out of `main`'s own
/// scope. `AppWindow` itself is the one field this does *not* hold
/// directly: every callback and timer here outlives the stack frame `main`
/// runs on, so this carries a [`slint::Weak`], resolved the same way each
/// call site resolves one of its own.
#[derive(Clone)]
struct Ctx {
    weak: slint::Weak<AppWindow>,
    plugins: Plugins,
    cache: PluginCache,
    fetching: Fetching,
    spawned_helpers: SpawnedHelpers,
    plugin_tx: mpsc::Sender<(String, u64, Vec<ProviderReading>)>,
    model: Providers,
    window_models: WindowModels,
    balance_models: BalanceModels,
    plugin_model: PluginRows,
    tray: TraySlot,
    tray_key: Rc<Cell<Option<u64>>>,
    registry_model: RegistryRows,
    registry_index_cache: RegistryIndexCache,
    registry_busy: RegistryBusy,
    registry_checking: Rc<Cell<bool>>,
    last_registry_check: Rc<Cell<Option<u64>>>,
    registry_tx: mpsc::Sender<RegistryCheckMsg>,
    install_tx: mpsc::Sender<(PendingKind, RegistryEntry, InstallOutcome)>,
    anchor: Anchor,
    shown_at: Rc<Cell<Instant>>,
    /// See [`HistoryShared`]. `()` when the feature is compiled out — the
    /// field exists either way so refresh plumbing doesn't fork on the flag.
    history: HistoryShared,
    /// See [`ProjectionCache`]. `()` when the feature is compiled out, for
    /// the same reason as `history`.
    projection_cache: ProjectionCache,
    /// See [`HistoryIo`]. Empty unit struct when the feature is compiled out.
    #[cfg_attr(not(feature = "history"), allow(dead_code))]
    history_io: HistoryIo,
    tray_click_at: Rc<Cell<Option<Instant>>>,
    tray_press_at: Rc<Cell<Option<Instant>>>,
    hidden_by_focus_at: Rc<Cell<Option<Instant>>>,
    opened_by_activation_at: Rc<Cell<Option<Instant>>>,
    /// A [`present_popover`] that asked for a placement before the winit
    /// window had a size — `window().size()` reads 0×0 until the first
    /// `Resized` event lands, and positioning a 0×0 frame drops it wherever
    /// the window manager defaults to. The winit-event hook replays this
    /// when the real size arrives. Timestamped so a request whose `Resized`
    /// never came (the window was never realized — that presentation never
    /// happened) cannot surface later and move a window the user has since
    /// parked somewhere. The flag marks a *settling* request — one a landed
    /// placement re-armed so the next `Resized` re-places against whatever
    /// size the cap sync and platform layout actually produced; settling
    /// replays bypass the dock-mode parking courtesy because they are the
    /// same presentation still converging, not a new one.
    pending_position: Rc<Cell<Option<PendingPosition>>>,
}

/// The refresh triple nearly every settings-sheet callback below closes
/// with: rebuild the plugin-manager rows, rebuild the provider rows, and
/// let the tray icon catch up — plus the Activity card, which every one of
/// these callbacks can change the provider set of (enable/disable, a surface
/// opt-in, reset, an option that re-fetches). All four only run once
/// `ctx.weak` still resolves — one guard shared by every call site, rather
/// than each one wrapping its own copy of this same triple in an identical
/// check.
fn refresh_all(ctx: &Ctx) {
    if let Some(app) = ctx.weak.upgrade() {
        refresh_plugins_model(&ctx.plugin_model, &ctx.plugins.borrow());
        refresh_model(
            &app,
            &ctx.model,
            &ctx.plugins.borrow(),
            &ctx.cache,
            &ctx.window_models,
            &ctx.balance_models,
            Projection {
                hist: &ctx.history,
                cache: &ctx.projection_cache,
            },
        );
        sync_tray_indicator(
            &ctx.tray,
            app.get_menu_bar_text(),
            &ctx.plugins.borrow(),
            &ctx.cache,
            &ctx.tray_key,
        );
        sync_activity(&app, ctx);
    }
}

/// The tray context menu's items and change-detection ids, threaded from
/// [`setup_tray`] into [`run_fast_timer`] — the only other place a click on
/// the native menu is read, or one of its two checkbox items' state is read
/// or written.
struct TrayMenu {
    autostart_item: CheckMenuItem,
    menubar_item: CheckMenuItem,
    refresh_id: MenuId,
    autostart_id: MenuId,
    menubar_id: MenuId,
    quit_id: MenuId,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Before anything else so much as looks at the config directory:
    // `platform::claim_single_instance` below, `diag::line` and
    // `seed::seed_if_empty` all create `<config>/tickover` the moment they
    // run — an instance lock, a log file, a seeded manifest — and once that
    // empty directory exists `migrate_legacy_dir` finds a destination already
    // there and does nothing, silently orphaning a still-full
    // `<config>/codex-limits`. So this runs first, before there is even a log
    // to report a failure into.
    let migrated_legacy_dir = match config::migrate_legacy_dir() {
        Ok(migrated) => migrated,
        Err(e) => {
            // `diag::line` cannot report this: it writes inside
            // `<config>/tickover`, the very directory whose existence turns
            // `migrate_legacy_dir` into a permanent no-op — and
            // `claim_single_instance` below would create that directory on
            // this launch anyway, so no later attempt would ever retry the
            // rename either. The only honest answer is stderr, a marker
            // left inside the *old* directory, and a nonzero exit: the app
            // does not start, and the next launch retries the move.
            eprintln!("could not migrate the old config directory: {e}");
            if let Some(old) = dirs::config_dir().map(|d| d.join("codex-limits")) {
                // Best-effort — whatever blocked the rename may block this
                // write too, and the exit below is the part that matters.
                // The marker travels with the directory on a later
                // successful rename and is removed there.
                let _ = std::fs::write(
                    old.join("MIGRATION-FAILED.txt"),
                    format!(
                        "Tickover could not move this directory to its new name \
                         (`codex-limits` -> `tickover`):\n\n{e}\n\nThe app exited rather than \
                         start up beside settings it would never see. Fix whatever blocked \
                         the move — the directory's permissions are the usual reason — and \
                         launch it again; the move is retried on every start. This file is \
                         removed once the move succeeds.\n"
                    ),
                );
            }
            // A tray app is launched from Finder/Dock/Explorer, not a
            // terminal — stderr above is for whoever captures a log, and the
            // marker lands only where the same permission failure may also
            // have blocked it. Without something on screen this whole path
            // reads as "the app silently does not start". `show_alert` is
            // osascript/MessageBoxW — neither needs the Slint loop that
            // never gets reached.
            show_alert(
                "Tickover could not start",
                &format!(
                    "The old `codex-limits` config directory could not be moved to `tickover`:\n\n\
                     {e}\n\nFix whatever blocked the move — the directory's permissions are the \
                     usual reason — and launch the app again. The move is retried on every start; \
                     see MIGRATION-FAILED.txt inside the old directory."
                ),
            );
            std::process::exit(1);
        }
    };
    // `tickover stats` is a CLI invocation, not a tray launch — it runs
    // here, before the single-instance claim and any Slint/tray setup, so
    // `tickover stats` in a terminal while the app is running prints stats
    // rather than signalling the running copy to open its panel.
    #[cfg(feature = "history")]
    if let Some(code) = stats_cli::maybe_run(|| {
        seed_and_upgrade_builtins(&seed::plugins_dir());
        load_plugins()
    }) {
        std::process::exit(code);
    }

    // Only when a pre-rename install was actually found and moved — a fresh
    // install never held the old login item this retires, and asking macOS
    // to touch one it does not hold can raise the same permission prompt
    // `autostart::set` swallows the failure of. A fresh install must not see
    // it for nothing.
    if migrated_legacy_dir {
        // Said once, here, rather than left to speak for itself: the "already
        // settled" branch of `upgrade_builtin_manifests` used to be the one
        // silent path through this kind of decision, and it cost a shipped
        // manifest once (see that function's docs). A migration is rarer and
        // more surprising than a settled one, so it earns a line even more.
        diag::line(
            "moved the old config directory to its new name; retiring the old \
                     \"Codex Limits\" login item too, if there was one"
                .to_string(),
        );
        // `retire_legacy_entry` carries the toggle forward on its own; this
        // just says so, the same reason the move above gets a line.
        if autostart::retire_legacy_entry() {
            diag::line(
                "launch-at-login was on for the old install — carried it forward to Tickover"
                    .to_string(),
            );
        }
    }

    // Before anything is created that would be visible or would poll: a second
    // copy is a second pill in the menu bar, a second timer asking every
    // provider, and a second writer of the auto-ping's on-disk bookkeeping.
    // The guard lives until `main` returns, which is the life of the app.
    let _instance = match platform::claim_single_instance() {
        Ok(guard) => guard,
        Err(platform::AlreadyRunning) => {
            // The copy already running answers this launch by opening its
            // panel; this one has nothing to add.
            platform::leave_show_request();
            diag::line("already running — asked the running copy to show its panel".to_string());
            return Ok(());
        }
    };

    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit");
    }

    let app = AppWindow::new()?;
    app.set_mono_family(ss(mono_family()));
    app.set_autostart(autostart::is_enabled());

    // First-run seeding happens exactly once, here — never inside
    // `load_plugins` (see that function's docs) — and only on a truly fresh
    // install (see `truly_fresh_install`'s own doc for why `dir`'s own
    // emptiness is not that question). The only other place the built-in
    // manifests get (re)written is the explicit "Reset plugins" action
    // (`seed::reseed_defaults`, in the `on_reset_plugins` handler below).
    let seeded_dir = seed::plugins_dir();
    seed_and_upgrade_builtins(&seeded_dir);
    let plugins: Plugins = Rc::new(RefCell::new(load_plugins()));
    let cache: PluginCache = Rc::new(RefCell::new(HashMap::new()));
    let fetching: Fetching = Rc::new(RefCell::new(HashMap::new()));
    let spawned_helpers: SpawnedHelpers = Rc::new(RefCell::new(Vec::new()));
    let anchor: Anchor = Rc::new(RefCell::new(None));
    let shown_at = Rc::new(Cell::new(Instant::now()));
    // When the status item was last clicked. Clicking it activates the app,
    // and dock mode restores the panel on exactly that activation edge — so
    // without this the two would fight over a single click and the panel would
    // flicker or land inverted. See `TRAY_CLICK_OWNS_ACTIVATION`.
    let tray_click_at: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
    // When the panel last hid itself because it lost focus. Pressing the
    // status item is what takes that focus away, so the hide lands *before*
    // the click that caused it — see `TRAY_CLICK_DISMISS_WINDOW`.
    let hidden_by_focus_at: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
    // This gesture's `Down` mark, set when it drains and taken by its `Up`
    // — `Some` means a press is in flight. It is what ties the gesture's
    // press time to *this* click rather than an older one's, which the
    // dismissed and absorbed checks both reason causally from (see
    // `tray_click_dismissed_panel`, `click_absorbed_by_its_activation`).
    let tray_press_at: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
    // When an unexplained activation edge last opened the panel. The
    // status-item click that caused it can still be in flight to the click
    // drain — when it arrives it is the same gesture's other half and must
    // be absorbed, not toggled; and since the edge opened before the click's
    // `rect` was known, the absorb also re-anchors the panel under the item
    // actually pressed (a click the user made is licence enough — in dock
    // mode the open itself deliberately did not move the window). See
    // `click_absorbed_by_its_activation`.
    let opened_by_activation_at: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
    // A presentation that wanted to place the window but found it still
    // 0×0 — winit realizes the window asynchronously after `show()`, so the
    // size (and with it `set_position`'s frame math) is not yet real. The
    // winit-event hook replays the placement on the first `Resized`.
    let pending_position: Rc<Cell<Option<PendingPosition>>> = Rc::new(Cell::new(None));
    // Change-detection key for the tray indicator (avoids icon churn).
    // `sync_tray_indicator_from` treats an unchanged key as "nothing to draw"
    // and returns before ever setting the icon or tooltip — `None` here means
    // nothing has been drawn yet, so the very first `tray_indicator_key` this
    // process computes, whatever value it happens to be, is always a change.
    let tray_key: Rc<Cell<Option<u64>>> = Rc::new(Cell::new(None));

    let model: Providers = Rc::new(VecModel::from(Vec::<ProviderData>::new()));
    app.set_providers(ModelRc::from(model.clone()));
    // Per-provider window models reused across refreshes (see [`WindowModels`]).
    let window_models: WindowModels = Rc::new(RefCell::new(HashMap::new()));
    // Per-provider balance models, the same reuse trick for balance rows —
    // see [`BalanceModels`].
    let balance_models: BalanceModels = Rc::new(RefCell::new(HashMap::new()));

    // Plugin-manager model (settings sheet), rebuilt from config whenever a
    // toggle changes or the manifest set is reloaded.
    let plugin_model: PluginRows = Rc::new(VecModel::from(Vec::<PluginRow>::new()));
    app.set_plugins(ModelRc::from(plugin_model.clone()));
    refresh_plugins_model(&plugin_model, &plugins.borrow());

    // Registry ("Check updates" / Install / Update): the
    // "available from registry" model, the last successful index fetch
    // (Install/Update resolve a `RegistryEntry` from this without a second
    // fetch of `index.toml`), and the install/update in-flight dedup set.
    let registry_model: RegistryRows = Rc::new(VecModel::from(Vec::<RegistryPluginRow>::new()));
    app.set_registry_new(ModelRc::from(registry_model.clone()));
    let registry_index_cache: RegistryIndexCache = Rc::new(RefCell::new(None));
    let registry_busy: RegistryBusy = Rc::new(RefCell::new(HashSet::new()));
    // Whether a "Check updates" fetch is already in flight. Without this,
    // a second click before the first reply lands spawns a second background
    // fetch of the same `index.toml` — wasted network, and two
    // `RegistryCheckMsg`s racing to be the one `apply_registry_check` last
    // applies. Set the moment the click spawns the thread, cleared the moment
    // its result (of either outcome) is drained below — never left set by a
    // click whose thread failed to spawn at all.
    let registry_checking: Rc<Cell<bool>> = Rc::new(Cell::new(false));
    // Unix seconds of the last successful "Check updates" — `None` renders
    // as Slint's own "Last checked: never" (`RegistryStatus::Idle`, never
    // touched here); `Some` drives the live "just now" → "Nm ago" relabeling
    // in the slow tick timer below.
    let last_registry_check: Rc<Cell<Option<u64>>> = Rc::new(Cell::new(None));

    // Background per-plugin fetch: one worker thread per fetch → a single
    // channel, shared by every plugin, polled on the UI thread. Each result
    // carries its own plugin id so the UI thread knows which cache slot to
    // replace.
    let (plugin_tx, plugin_rx) = mpsc::channel::<(String, u64, Vec<ProviderReading>)>();
    // "Check updates": the background fetch+parse of `index.toml` reports
    // back over this channel — network error, malformed index, or a parsed
    // `RegistryIndex` (see `RegistryCheckMsg`).
    let (registry_tx, registry_rx) = mpsc::channel::<RegistryCheckMsg>();
    // Install/Update: the background fetch+verify of one manifest reports
    // back over this channel, tagged with which action it was and the
    // registry entry it came from (see `PendingKind`/`InstallOutcome`) — the
    // trust dialog and the actual disk write both need the UI thread, so
    // only the network+sha256 half runs off it.
    let (install_tx, install_rx) = mpsc::channel::<(PendingKind, RegistryEntry, InstallOutcome)>();
    // History scan worker → UI: the freshly scanned-and-committed store, so
    // the UI thread only ever installs a snapshot, never opens one itself.
    // The scan runs off the UI thread (IO under a wall-clock budget); the
    // receiver lives in `run_slow_timer`.
    #[cfg(feature = "history")]
    let (history_tx, history_rx) = mpsc::channel::<tickover::history::store::HistoryStore>();

    // Slint creates the native macOS application lazily. Deferring tray
    // construction by one event-loop turn (`setup_tray`, below) makes the
    // status item durable even when the popover has not been shown yet —
    // declared here, ahead of that, so `Ctx` can carry it from the start.
    let tray: TraySlot = Rc::new(RefCell::new(None));

    // The UI-side history snapshot (see [`HistoryShared`]): installed from
    // each scan-worker commit; `()` when the feature is compiled out.
    #[cfg(feature = "history")]
    let history_cell: HistoryShared = Rc::new(RefCell::new(None));
    #[cfg(not(feature = "history"))]
    let history_cell: HistoryShared = ();

    // See [`ProjectionCache`] — cleared alongside `history_cell` every time
    // it changes, and wherever the enabled plugin set can.
    #[cfg(feature = "history")]
    let projection_cache: ProjectionCache = Rc::new(RefCell::new(HashMap::new()));
    #[cfg(not(feature = "history"))]
    let projection_cache: ProjectionCache = ();

    let ctx = Ctx {
        weak: app.as_weak(),
        plugins: plugins.clone(),
        cache: cache.clone(),
        fetching: fetching.clone(),
        spawned_helpers: spawned_helpers.clone(),
        plugin_tx: plugin_tx.clone(),
        model: model.clone(),
        window_models: window_models.clone(),
        balance_models: balance_models.clone(),
        plugin_model: plugin_model.clone(),
        tray: tray.clone(),
        tray_key: tray_key.clone(),
        registry_model: registry_model.clone(),
        registry_index_cache: registry_index_cache.clone(),
        registry_busy: registry_busy.clone(),
        registry_checking: registry_checking.clone(),
        last_registry_check: last_registry_check.clone(),
        registry_tx: registry_tx.clone(),
        install_tx: install_tx.clone(),
        anchor: anchor.clone(),
        shown_at: shown_at.clone(),
        history: history_cell,
        projection_cache,
        #[cfg(feature = "history")]
        history_io: HistoryIo {
            tx: history_tx,
            busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        },
        #[cfg(not(feature = "history"))]
        history_io: HistoryIo,
        tray_click_at: tray_click_at.clone(),
        hidden_by_focus_at: hidden_by_focus_at.clone(),
        tray_press_at: tray_press_at.clone(),
        opened_by_activation_at: opened_by_activation_at.clone(),
        pending_position: pending_position.clone(),
    };

    wire_ui_callbacks(&app, &ctx);

    let menubar_on = config::menu_bar_text();
    app.set_menu_bar_text(menubar_on);
    app.set_menu_bar_text_label(ss(menu_bar_text_label()));

    wire_frameless_chrome(&app, &ctx);

    let (tray_menu, tray_init_timer) = setup_tray(&app, &ctx, menubar_on)?;

    // Local usage history: the store the panel reads (projections + the
    // Activity card) lives on the UI side and is reopened whenever the scan
    // worker reports a commit. First open is synchronous — the panel can be
    // raised before the first scan finishes, and "no store yet" must not
    // read as "no history".
    #[cfg(feature = "history")]
    spawn_history_scan(&ctx);
    #[cfg(feature = "history")]
    {
        // Read-only: this open does not hold the store lock, and the scan
        // thread spawned just above may be committing at this moment.
        *ctx.history.borrow_mut() = tickover::history::default_dir()
            .and_then(|d| tickover::history::store::HistoryStore::open_read_only(&d).ok());
        sync_activity(&app, &ctx);
    }

    wire_plugin_manager_callbacks(&app, &ctx);

    wire_registry_callbacks(&app, &ctx);

    // ── First readings ──────────────────────────────────────────────────
    // Read once, at start-up, and carried to both places below that ask
    // about it — this and the `TICKOVER_SNAPSHOT_SETTINGS`/snapshot-taking
    // block further down.
    let snapshot_path = std::env::var_os("TICKOVER_SNAPSHOT");
    if snapshot_path.is_some() {
        // A screenshot needs data present synchronously, before the first
        // render — every plugin is fetched on this thread, blocking.
        *cache.borrow_mut() = sync_fetch_all(&plugins.borrow());
    } else {
        spawn_all_plugin_fetches(&plugins.borrow(), &plugin_tx, &fetching, Instant::now());
    }
    refresh_model(
        &app,
        &model,
        &plugins.borrow(),
        &cache,
        &window_models,
        &balance_models,
        Projection {
            hist: &ctx.history,
            cache: &ctx.projection_cache,
        },
    );
    sync_tray_indicator(&tray, menubar_on, &plugins.borrow(), &cache, &tray_key);

    if std::env::var_os("TICKOVER_SHOW_ON_START").is_some() || platform::dock_mode() {
        present_popover(
            &app,
            &anchor,
            &shown_at,
            &pending_position,
            Shown::ByAnythingElse,
        );
    }

    if let Some(path) = snapshot_path {
        present_popover(
            &app,
            &anchor,
            &shown_at,
            &pending_position,
            Shown::ByAnythingElse,
        );
        // Snapshot the settings sheet instead of the gauges when asked.
        if std::env::var_os("TICKOVER_SNAPSHOT_SETTINGS").is_some() {
            app.set_settings_open(true);
        }
        let weak = app.as_weak();
        Timer::single_shot(Duration::from_millis(700), move || {
            // Not attempted on Windows. `take_snapshot` there returns a
            // fully transparent buffer — measured on both the femtovg and
            // the software renderer, with the window visible, sized and
            // drawn on screen at the time — so the only thing it can produce
            // is an empty PNG reported as a success. Worse, it sometimes
            // does not return at all: roughly one run in ten aborts inside
            // femtovg's `imgref` on `assertion failed: stride > 0`, taking
            // the process down with it. The window really is drawn — every
            // screenshot of it on this platform was captured off the screen
            // — so that is what the message points at.
            #[cfg(target_os = "windows")]
            {
                let _ = &weak;
                eprintln!(
                    "[tickover] TICKOVER_SNAPSHOT is not supported on Windows: the \
                     renderer hands back an empty image for a window it has drawn correctly. \
                     Capture the screen instead. Nothing written to {path:?}."
                );
            }
            #[cfg(not(target_os = "windows"))]
            if let Some(app) = weak.upgrade() {
                match app.window().take_snapshot() {
                    Ok(buf) => {
                        let (w, h) = (buf.width(), buf.height());
                        // Written straight from the buffer `take_snapshot`
                        // handed back, not a copy of it: `image::save_buffer`
                        // encodes from a `&[u8]` directly, so neither the
                        // `.to_vec()` this used to make nor the intermediate
                        // `RgbaImage` it fed are needed to reach `.save()`.
                        let bytes = buf.as_bytes();
                        let got = bytes.len();
                        let want = (w as usize) * (h as usize) * 4;
                        if got != want {
                            diag::line(format!(
                                "snapshot {w}x{h}: buffer holds {got} bytes, {want} needed \
                                 for RGBA8 at that size, nothing written to {path:?}"
                            ));
                        } else {
                            match image::save_buffer(
                                std::path::Path::new(&path),
                                bytes,
                                w,
                                h,
                                image::ColorType::Rgba8,
                            ) {
                                Ok(()) => diag::line(format!("snapshot {w}x{h} -> {path:?}")),
                                Err(e) => diag::line(format!(
                                    "snapshot {w}x{h}: failed to write {path:?}: {e}"
                                )),
                            }
                        }
                    }
                    Err(e) => {
                        diag::line(format!("snapshot: take_snapshot failed: {e}"));
                    }
                }
            }
            let _ = slint::quit_event_loop();
        });
    }

    // ── Timers ──────────────────────────────────────────────────────────
    let _event_timer = run_fast_timer(&app, &ctx, tray_menu, plugin_rx, registry_rx, install_rx);
    #[cfg(feature = "history")]
    let _tick_timer = run_slow_timer(&app, &ctx, history_rx);
    #[cfg(not(feature = "history"))]
    let _tick_timer = run_slow_timer(&app, &ctx);

    Timer::single_shot(Duration::from_millis(60), platform::set_accessory_policy);

    let _reopen_timer = run_dock_reopen_timer(&app, &ctx);

    // `tray_init_timer`'s own single-shot build (`setup_tray`, above) still
    // has to fire after the event loop starts — kept alive down here, the
    // same as every other `Timer` in this function.
    let _tray_init_timer = tray_init_timer;

    slint::run_event_loop_until_quit()?;
    Ok(())
}

/// The panel's own "Refresh" button: a fetch of every plugin, and — once it
/// lands — a rebuild of the provider rows.
fn wire_ui_callbacks(app: &AppWindow, ctx: &Ctx) {
    {
        let ctx = ctx.clone();
        app.on_refresh(move || {
            spawn_all_plugin_fetches(
                &ctx.plugins.borrow(),
                &ctx.plugin_tx,
                &ctx.fetching,
                Instant::now(),
            );
            if let Some(app) = ctx.weak.upgrade() {
                refresh_model(
                    &app,
                    &ctx.model,
                    &ctx.plugins.borrow(),
                    &ctx.cache,
                    &ctx.window_models,
                    &ctx.balance_models,
                    Projection {
                        hist: &ctx.history,
                        cache: &ctx.projection_cache,
                    },
                );
            }
        });
    }
    // Activity card: the range toggle re-renders from the same snapshot,
    // "Full report" opens the generated HTML, and the first-run button
    // kicks a scan rather than waiting for the slow timer's cadence.
    {
        let ctx = ctx.clone();
        let weak = app.as_weak();
        app.on_activity_range_changed(move |_| {
            if let Some(app) = weak.upgrade() {
                sync_activity(&app, &ctx);
            }
        });
    }
    {
        let ctx2 = ctx.clone();
        app.on_open_report(move || open_history_report(&ctx2));
        let ctx2 = ctx.clone();
        let weak2 = app.as_weak();
        app.on_check_log_paths(move || {
            spawn_history_scan(&ctx2);
            // `spawn_history_scan` raises `ctx.history_io.busy` before this
            // returns — but nothing samples it until the next `sync_activity`
            // call, which without this is whichever comes first: a range
            // toggle, or the scan's own commit finishing. Sampling it here
            // is what makes the button's only visible effect (the header
            // switching to "scanning…") show up on the very click that
            // asked for it, not on some later, unrelated event.
            if let Some(app) = weak2.upgrade() {
                sync_activity(&app, &ctx2);
            }
        });
    }
}

/// Only platforms that draw their own edge around a frameless window want
/// the card flush with the window bounds (macOS does, Windows does not —
/// there the card's own border and shadow are the flyout's only chrome).
/// Wires the hide-on-focus-loss handler and the card's own drag handle.
fn wire_frameless_chrome(app: &AppWindow, ctx: &Ctx) {
    use slint::winit_030::{winit::event::WindowEvent, EventResult, WinitWindowAccessor};
    app.set_system_window_edge(cfg!(target_os = "macos"));
    // Dock mode always: the panel is an ordinary window there, with no title
    // bar to grab. A tray flyout is a different matter, and the answer is not
    // the same on both platforms. On macOS it hangs off a status item in a
    // menu bar that is one fixed row at the top of the screen, so it is never
    // in the way of anything and dragging it off that anchor would only
    // strand it. Windows hangs it off a taskbar the user can move to any edge,
    // make several rows tall, or set to auto-hide — and the flyout can land on
    // top of whatever they were reading. Being able to shove it aside is worth
    // more there than keeping it pinned, and costs nothing: the next open
    // re-anchors it against the item regardless.
    app.set_draggable(platform::dock_mode() || cfg!(target_os = "windows"));
    {
        let ctx = ctx.clone();
        // Dock mode has no tray icon to re-open the panel from, so a window
        // that vanished on focus loss could never be brought back.
        let auto_hide = std::env::var_os("TICKOVER_SNAPSHOT").is_none()
            && std::env::var_os("TICKOVER_SHOW_ON_START").is_none()
            && !platform::dock_mode();
        app.window().on_winit_window_event(move |_win, event| {
            if let WindowEvent::Focused(false) = event {
                if auto_hide && ctx.shown_at.get().elapsed() > Duration::from_millis(250) {
                    if let Some(app) = ctx.weak.upgrade() {
                        let _ = app.window().hide();
                        // A hidden window's placement requests die with the
                        // presentation — a settling re-arm must not survive
                        // to re-place whatever opens next.
                        ctx.pending_position.set(None);
                        // Remember *when*, so the click that took this focus
                        // away is not then read as a request to re-open.
                        ctx.hidden_by_focus_at.set(Some(Instant::now()));
                    }
                }
            }
            // A placement deferred because the window was still 0×0 — its
            // real size arrives as the first `Resized`. Replay it then, with
            // the freshest anchor the click drain has since recorded — but
            // never from inside this hook: it can run before the backend has
            // stored the size the event carries, so `window().size()` here
            // reads the *previous* size — 0×0 on the very first resize and
            // the stale old frame on every settling one. Replaying one turn
            // later always sees the size this resize installed.
            if let WindowEvent::Resized(size) = event {
                if size.width > 0 && size.height > 0 && ctx.pending_position.get().is_some() {
                    let ctx = ctx.clone();
                    Timer::single_shot(Duration::ZERO, move || replay_pending_position(&ctx));
                }
            }
            EventResult::Propagate
        });
    }

    // Drag the frameless window by its own background (see the TouchArea
    // in `app.slint`). Decorations are deliberately left off even in dock
    // mode: a title bar would sit above a card that is flush with the
    // window edge, which is exactly the doubled-chrome look the layout
    // avoids.
    {
        let ctx = ctx.clone();
        app.on_start_drag(move || {
            // The user just took manual control of the position — any
            // deferred or settling placement must not yank it back, and a
            // dragged window counts as placed: dock mode must not later
            // move it as "never positioned".
            ctx.pending_position.set(None);
            POPOVER_PLACED.with(|placed| placed.set(true));
            if let Some(app) = ctx.weak.upgrade() {
                app.window().with_winit_window(|win| {
                    let _ = win.drag_window();
                });
            }
        });
    }
}

/// Builds the native status-item menu, defers building the status item
/// itself to right after the event loop starts (see the timer below), and
/// wires the two callbacks a click on one of its own toggle items reaches
/// (`autostart-changed`, `menu-bar-text-changed`). The tray context menu
/// now carries only the app-wide toggles; per-plugin ping / opt-in-surface
/// options moved into the settings-sheet plugin manager (their well-known
/// ids live only in `config`'s legacy-key bridge).
///
/// Returns the menu's items and ids for [`run_fast_timer`] — the only other
/// place a click on the native menu, or either checkbox's state, is read —
/// and the deferred build's own [`Timer`]; `main` must keep that alive for
/// the rest of the run, the same as every other `Timer` here.
fn setup_tray(
    app: &AppWindow,
    ctx: &Ctx,
    menubar_on: bool,
) -> Result<(TrayMenu, Timer), Box<dyn std::error::Error>> {
    let menu = Menu::new();
    let refresh_item = MenuItem::new("Refresh now", true, None);
    let autostart_item = CheckMenuItem::new("Launch at login", true, autostart::is_enabled(), None);
    let menubar_item = CheckMenuItem::new(menu_bar_text_label(), true, menubar_on, None);
    let quit_item = MenuItem::new("Quit", true, None);
    menu.append(&refresh_item)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&autostart_item)?;
    menu.append(&menubar_item)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&quit_item)?;

    let refresh_id = refresh_item.id().clone();
    let autostart_id = autostart_item.id().clone();
    let menubar_id = menubar_item.id().clone();
    let quit_id = quit_item.id().clone();

    {
        let ctx = ctx.clone();
        let check = autostart_item.clone();
        app.on_autostart_changed(move |requested| {
            let actual = autostart::set(requested);
            check.set_checked(actual);
            if let Some(app) = ctx.weak.upgrade() {
                app.set_autostart(actual);
            }
        });
    }

    let tray_builder = TrayIconBuilder::new()
        .with_tooltip("Tickover")
        // Set an initial title while the native status item is created. The
        // live compact quota title replaces it after the first refresh.
        .with_title("Tickover")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false);
    let tray_builder = match load_tray_icon() {
        Some(icon) => {
            #[cfg(target_os = "macos")]
            {
                tray_builder.with_icon(icon).with_icon_as_template(true)
            }
            #[cfg(not(target_os = "macos"))]
            {
                tray_builder.with_icon(icon)
            }
        }
        None => tray_builder,
    };
    // Slint creates the native macOS application lazily. Deferring tray
    // construction by one event-loop turn makes the status item durable even
    // when the popover has not been shown yet.
    let tray_builder = Rc::new(RefCell::new(Some(tray_builder)));
    let tray_init_timer = Timer::default();
    {
        let ctx = ctx.clone();
        let tray_builder = tray_builder.clone();
        tray_init_timer.start(TimerMode::SingleShot, Duration::from_millis(1), move || {
            let Some(tray_builder) = tray_builder.borrow_mut().take() else {
                return;
            };
            // Built in dock mode too. Dock mode exists because the status item
            // cannot be *relied* on, not because it is unwanted: when the menu
            // bar does have room, the item is the whole point of this app —
            // it is where the numbers live. The two used to be exclusive
            // because a tray click also activates the app, so the
            // activation-edge restore and the tray's own toggle raced each
            // other; `tray_click_at` below is what settles that.
            match tray_builder.build() {
                Ok(native) => {
                    *ctx.tray.borrow_mut() = Some(Rc::new(native));
                    sync_tray_indicator(
                        &ctx.tray,
                        config::menu_bar_text(),
                        &ctx.plugins.borrow(),
                        &ctx.cache,
                        &ctx.tray_key,
                    );
                }
                Err(error) => {
                    diag::line(format!("could not create menu-bar item: {error}"));
                }
            }
        });
    }

    {
        let ctx = ctx.clone();
        let check = menubar_item.clone();
        app.on_menu_bar_text_changed(move |enabled| {
            config::set_menu_bar_text(enabled);
            check.set_checked(enabled);
            if let Some(app) = ctx.weak.upgrade() {
                app.set_menu_bar_text(enabled);
            }
            sync_tray_indicator(
                &ctx.tray,
                enabled,
                &ctx.plugins.borrow(),
                &ctx.cache,
                &ctx.tray_key,
            );
        });
    }

    Ok((
        TrayMenu {
            autostart_item,
            menubar_item,
            refresh_id,
            autostart_id,
            menubar_id,
            quit_id,
        },
        tray_init_timer,
    ))
}

/// Clear `<id>.toml` from `dir` when it is this plugin's *unparsable*
/// remnant — a file `find_plugin_manifest_path` can never match (it keys by
/// parsed id, and this one does not parse) but `install_write` still refuses
/// to clobber, dead-ending a later Install with no row left to remove it
/// from. A file at the conventional name that parses as a *different* id is
/// another plugin's manifest squatting on it — that one stays, and `true` is
/// still answered: nothing here was this plugin's to remove.
///
/// Returns whether the conventional-name slot is free of such a remnant:
/// `false` when a removal was attempted and failed, or when the metadata
/// read that decides whether to attempt one failed for any reason but
/// absence (`NotFound` on either read is a scan→remove race, already free).
/// Callers use that to decide whether the rest of the removal bookkeeping
/// may run — wiping `plugin.<id>.*` config while a broken `<id>.toml`
/// survives would resurrect the plugin with its settings reset if the file
/// ever parses again, and a metadata error says nothing about whether it
/// still does.
///
/// `symlink_metadata`, not `exists()`: a dangling symlink at the name blocks
/// `install_write` just as surely, and `remove_file` on it removes the link,
/// never a target. A *directory* at the name blocks install the same way —
/// `remove_dir` takes an empty one (a populated one fails and stays the
/// user's to clear).
fn remove_unparsable_remnant(dir: &std::path::Path, id: &str) -> bool {
    let remnant = dir.join(format!("{id}.toml"));
    let foreign =
        tickover::plugin::read_regular_file(&remnant, tickover::plugin::SMALL_FILE_MAX_BYTES)
            .and_then(|text| PluginManifest::from_str(&text).ok())
            .is_some_and(|m| m.id != id);
    if foreign {
        return true;
    }
    let meta = match remnant.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(e) => {
            diag::line(format!(
                "remove-plugin: could not check for a remnant at {}: {e}",
                remnant.display()
            ));
            return false;
        }
    };
    let gone = if meta.file_type().is_dir() {
        std::fs::remove_dir(&remnant)
    } else {
        std::fs::remove_file(&remnant)
    };
    match gone {
        Ok(()) => {
            diag::line(format!(
                "remove-plugin: removed {} — unparsable remnant of id \"{id}\"",
                remnant.display()
            ));
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            diag::line(format!(
                "remove-plugin: could not remove remnant {}: {e}",
                remnant.display()
            ));
            false
        }
    }
}

/// The settings sheet's plugin manager. Each toggle persists to `config` by
/// plugin/surface id, then rebuilds the plugin-manager model (so
/// sub-toggles dim with their parent) and — where the change affects what
/// is fetched or shown — the provider list and tray, via [`refresh_all`].
/// Everything stays generic over plugin ids; the well-known codex/claude
/// bridge lives entirely in `config`.
fn wire_plugin_manager_callbacks(app: &AppWindow, ctx: &Ctx) {
    {
        let ctx = ctx.clone();
        app.on_plugin_enabled_changed(move |id, on| {
            let id = id.to_string();
            config::set_plugin_enabled(&id, on);
            // The projection cache is keyed by provider id alone, not by
            // whether that provider is currently enabled, so this toggle
            // can't actually stale an entry — cleared anyway, since a
            // future keying that did depend on the enabled set would
            // otherwise have one silent exception to find again.
            #[cfg(feature = "history")]
            ctx.projection_cache.borrow_mut().clear();
            if on {
                // Re-enabled: fetch it now so its row appears without waiting
                // for the next refresh cadence.
                let guard = ctx.plugins.borrow();
                if let Some(m) = plugin_by_id(&guard, &id) {
                    spawn_plugin_fetch(
                        m,
                        active_surface_ids(m),
                        plugin_options(m),
                        &ctx.plugin_tx,
                        &ctx.fetching,
                        Instant::now(),
                    );
                }
            } else {
                // Disabled: drop its cached readings so it disappears at once
                // (fetch is gated too, so nothing repopulates the slot).
                ctx.cache.borrow_mut().remove(&id);
            }
            refresh_all(&ctx);
        });
    }
    {
        let ctx = ctx.clone();
        app.on_plugin_ping_changed(move |id, on| {
            config::set_plugin_ping(id.as_ref(), on);
            // The auto-ping gate reads config live; only the model needs a
            // refresh to keep the checkbox in sync.
            if ctx.weak.upgrade().is_some() {
                refresh_plugins_model(&ctx.plugin_model, &ctx.plugins.borrow());
            }
        });
    }
    {
        let ctx = ctx.clone();
        app.on_surface_opt_in_changed(move |plugin_id, surface_id, on| {
            let plugin_id = plugin_id.to_string();
            config::set_plugin_surface_enabled(&plugin_id, surface_id.as_ref(), on);
            // Enabling: re-fetch so the surface shows at once (a disabled one
            // needs no fetch — `readings` drops the now-inactive surface at read
            // time). Fetching on *disable* would only fire a redundant request
            // and risk a late reply landing the surface back in the cache before
            // the next filter, so it is skipped entirely.
            if on {
                let guard = ctx.plugins.borrow();
                if let Some(m) = plugin_by_id(&guard, &plugin_id) {
                    spawn_plugin_fetch(
                        m,
                        active_surface_ids(m),
                        plugin_options(m),
                        &ctx.plugin_tx,
                        &ctx.fetching,
                        Instant::now(),
                    );
                }
            } else {
                // Drop what the surface last read, the way disabling a whole
                // plugin drops its readings. `readings_with` already hides an
                // inactive surface, so this changes nothing on screen — what it
                // changes is what the *next* fetch compares against. A stale
                // healthy reading left here is a row that was taken off the
                // panel by a toggle and would then be announced as having
                // "disappeared" the moment the surface is switched back on and
                // the token turns out to be gone (`credentials_just_lost`).
                drop_surface_reading(&ctx.cache, &plugin_id, surface_id.as_ref());
            }
            refresh_all(&ctx);
        });
    }
    {
        let ctx = ctx.clone();
        app.on_reset_plugins(move || {
            // This is an overwrite, not a refresh: get an explicit native
            // answer before even resolving the plugin directory or touching
            // the live cache. A closed or unavailable dialog fails closed.
            let confirmed = confirm_reset_plugins();
            // Just like removal, the native dialog took focus. Reset this
            // after it closes so the queued focus-loss event cannot hide the
            // settings sheet immediately after either answer.
            ctx.shown_at.set(Instant::now());
            if !confirmed {
                return;
            }
            // Restore the built-in codex/claude manifests (leaving any
            // third-party manifest and every user config toggle untouched),
            // then reload the manifest set and re-fetch under it.
            let dir = seed::plugins_dir();
            match seed::reseed_defaults(&dir) {
                Ok(outcome) => {
                    for (path, e) in &outcome.failed {
                        diag::line(format!("could not reset {}: {e}", path.display()));
                    }
                    if let Some((title, message)) = reset_plugins_failure_alert(&outcome) {
                        show_alert(title, message);
                    }
                }
                Err(e) => {
                    diag::line(format!("could not reset plugins in {}: {e}", dir.display()));
                    show_alert(
                        "Could not reset plugins",
                        "No bundled manifests were changed. See the diagnostics log for details.",
                    );
                }
            }
            let previous = ctx.plugins.borrow().clone();
            *ctx.plugins.borrow_mut() = load_plugins();
            // A reseeded built-in's manifest can differ from the one it
            // replaces (a customised URL reverting to the shipped one, say)
            // under the same id and the same token — see
            // `forget_changed_manifests`'s own doc for why that needs its
            // own invalidation, separate from `ctx.cache.clear()` below.
            forget_changed_manifests(&previous, &ctx.plugins.borrow());
            ctx.cache.borrow_mut().clear();
            #[cfg(feature = "history")]
            ctx.projection_cache.borrow_mut().clear();
            // Clear in-flight markers so the fresh fetches below aren't
            // deduped away by an old worker that is still running against the
            // pre-reset manifest — otherwise its stale result would be the one
            // that lands in the (now-cleared) cache.
            ctx.fetching.borrow_mut().clear();
            spawn_all_plugin_fetches(
                &ctx.plugins.borrow(),
                &ctx.plugin_tx,
                &ctx.fetching,
                Instant::now(),
            );
            refresh_all(&ctx);
            // The error alert above (if any) also takes focus. Keep the
            // grace period aligned with the remove-plugin confirmation.
            ctx.shown_at.set(Instant::now());
        });
    }
    {
        let ctx = ctx.clone();
        app.on_plugin_option_changed(move |id, key, on| {
            let id = id.to_string();
            config::set_plugin_option(&id, key.as_ref(), on);
            // Unlike a ping toggle (which only gates the auto-ping and needs
            // no refetch), an option is substituted straight into the
            // outgoing request (a header, URL or log-file path — see
            // `plugin::substitute_options`), so the currently cached reading
            // would otherwise stay visibly stale until the next scheduled
            // tick. Refetch immediately, mirroring the "enabling" branch of
            // `surface-opt-in-changed` above.
            {
                let guard = ctx.plugins.borrow();
                if let Some(m) = plugin_by_id(&guard, &id) {
                    spawn_plugin_fetch(
                        m,
                        active_surface_ids(m),
                        plugin_options(m),
                        &ctx.plugin_tx,
                        &ctx.fetching,
                        Instant::now(),
                    );
                }
            }
            refresh_all(&ctx);
            // A native dialog never opens for this callback, but keeping the
            // popover's focus-loss clock fresh here too costs nothing —
            // the callbacks that do open one do the same, so the clock's
            // meaning stays uniform across the manager's surface.
            ctx.shown_at.set(Instant::now());
        });
    }
    {
        // Add a third-party plugin: pick a `.toml` via a native file dialog,
        // validate it, and copy it into the plugins directory under
        // `<id>.toml` (not the picked file's own name — see
        // `plugin_manifest_target`'s doc comment for why the id is what
        // matters, and `find_plugin_manifest_path`'s for why the filename is
        // only ever a convention, never something later code trusts).
        let ctx = ctx.clone();
        app.on_add_plugin(move || {
            // A labeled block, not a chain of early `return`s: every exit
            // path below (Cancel, a bad file, an `id` collision, a write
            // failure) still needs the trailing `shown_at.set` after it —
            // see that statement's own doc comment for why.
            'import: {
                let Some(picked) = pick_toml_file() else {
                    break 'import;
                }; // Cancel/closed
                if picked.extension().and_then(|e| e.to_str()) != Some("toml") {
                    diag::line(format!(
                        "add-plugin: {} is not a .toml file",
                        picked.display()
                    ));
                    show_alert(
                        "Not a plugin manifest",
                        "Choose a \".toml\" plugin manifest file.",
                    );
                    break 'import;
                }
                let text = match std::fs::read_to_string(&picked) {
                    Ok(t) => t,
                    Err(e) => {
                        diag::line(format!(
                            "add-plugin: could not read {}: {e}",
                            picked.display()
                        ));
                        show_alert("Could not read file", &e.to_string());
                        break 'import;
                    }
                };
                let manifest = match PluginManifest::from_str(&text) {
                    Ok(m) => m,
                    Err(e) => {
                        diag::line(format!(
                            "add-plugin: invalid manifest {}: {e}",
                            picked.display()
                        ));
                        show_alert("Invalid plugin manifest", &e);
                        break 'import;
                    }
                };
                // A file picked off disk is exactly as third-party as one
                // the registry would have downloaded — `analyze_trust` and
                // the same dialog `handle_install_outcome` shows a registry
                // install gate this path too, before anything is written.
                // Nothing here special-cases a manifest that happens to
                // read from a file already sitting on this machine: an
                // imported `.toml` is not vetted by anything upstream of
                // this point, unlike the bundled manifests `seed` writes,
                // which are never routed through this callback at all.
                let disclosure = registry::analyze_trust(&manifest, registry::TRUSTED_HOSTS);
                if disclosure.requires_approval {
                    let allowed_hosts = all_allowed_hosts(&manifest);
                    if !show_trust_dialog(&manifest.id, &disclosure, &allowed_hosts) {
                        diag::line(format!(
                            "add-plugin: \"{}\" refused at the trust dialog",
                            manifest.id
                        ));
                        break 'import;
                    }
                }
                let dir = seed::plugins_dir();
                if let Err(e) = std::fs::create_dir_all(&dir) {
                    diag::line(format!(
                        "add-plugin: could not create {}: {e}",
                        dir.display()
                    ));
                    show_alert("Could not import plugin", &e.to_string());
                    break 'import;
                }
                // `PluginManifest::from_str` above already restricted `id` to
                // a safe charset (`plugin::manifest::validate`), so this can
                // only fail if `dir` itself doesn't resolve cleanly — but the
                // containment check runs unconditionally anyway (defence in
                // depth, see `plugin_manifest_target`'s own docs).
                let Some(target) = plugin_manifest_target(&dir, &manifest.id) else {
                    diag::line(format!(
                        "add-plugin: refusing unsafe target path for id \"{}\"",
                        manifest.id
                    ));
                    show_alert(
                        "Invalid plugin manifest",
                        &format!("Plugin id \"{}\" is not a valid filename.", manifest.id),
                    );
                    break 'import;
                };
                // Refuse a silent clobber in memory: a *different*-named file
                // already loaded under this id — `dedup_plugin_ids` would
                // otherwise just drop the newly-added one without telling the
                // user anything happened. The on-disk case (same filename
                // already there) is caught below by `create_new` instead of a
                // separate `target.exists()` check — TOCTOU-safe: nothing can
                // create the file between a check and the write.
                if ctx.plugins.borrow().iter().any(|m| m.id == manifest.id) {
                    diag::line(format!(
                        "add-plugin: \"{}\" is already loaded, refusing the import",
                        manifest.id
                    ));
                    show_alert(
                        "Plugin already exists",
                        &format!("A plugin with id \"{}\" is already installed.", manifest.id),
                    );
                    break 'import;
                }
                // Stage the bytes under a temp sibling and publish with
                // `hard_link` — an atomic create that refuses to clobber.
                // `target` is never written through and never unlinked on
                // this path: the only `remove_file` below is our own temp
                // file, so a foreign file that races into `target` can
                // neither be deleted nor overwritten by us, and a loader
                // can never observe a half-written manifest. (The plugins
                // dir lives under the OS config dir; the filesystems that
                // host it — APFS, NTFS, ext4 — all do hard links.)
                let tmp = match tickover::plugin::stage_temp_file(&target, text.as_bytes()) {
                    Ok(tmp) => tmp,
                    Err(e) => {
                        diag::line(format!(
                            "add-plugin: could not write {}: {e}",
                            target.display()
                        ));
                        show_alert("Could not import plugin", &e.to_string());
                        break 'import;
                    }
                };
                if let Err(e) = std::fs::hard_link(&tmp, &target) {
                    let _ = std::fs::remove_file(&tmp);
                    // `AlreadyExists` is the expected kind, but a file that
                    // raced in after the check above can surface under a
                    // different one on some filesystems — either way the
                    // slot is taken and we refuse to clobber it.
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        || target.symlink_metadata().is_ok()
                    {
                        diag::line(format!(
                            "add-plugin: {} already exists on disk, refusing to clobber it",
                            target.display()
                        ));
                        show_alert(
                            "Plugin already exists",
                            &format!("A plugin with id \"{}\" is already installed.", manifest.id),
                        );
                    } else {
                        diag::line(format!(
                            "add-plugin: could not create {}: {e}",
                            target.display()
                        ));
                        show_alert("Could not import plugin", &e.to_string());
                    }
                    break 'import;
                }
                let _ = std::fs::remove_file(&tmp);
                // `reload_and_fetch` already rebuilds the plugin-manager
                // model on its own (`reload_manifests_only`, inside it), so
                // only the provider rows and the tray still need a refresh
                // here — this pair, not `refresh_all`, or the plugin-manager
                // rows would be rebuilt from the same data twice.
                reload_and_fetch(
                    &ctx.plugins,
                    &ctx.fetching,
                    &ctx.plugin_model,
                    &ctx.plugin_tx,
                    &ctx.projection_cache,
                );
                if let Some(app) = ctx.weak.upgrade() {
                    refresh_model(
                        &app,
                        &ctx.model,
                        &ctx.plugins.borrow(),
                        &ctx.cache,
                        &ctx.window_models,
                        &ctx.balance_models,
                        Projection {
                            hist: &ctx.history,
                            cache: &ctx.projection_cache,
                        },
                    );
                    sync_tray_indicator(
                        &ctx.tray,
                        app.get_menu_bar_text(),
                        &ctx.plugins.borrow(),
                        &ctx.cache,
                        &ctx.tray_key,
                    );
                    // Not routed through `refresh_all`: `reload_and_fetch`
                    // above already did its plugin-manager half. A manifest
                    // that declares `[history]` must show the Activity card
                    // the moment it is imported, same as every other path
                    // that changes the provider set.
                    sync_activity(&app, &ctx);
                }
            }
            // Every path above closed with a native dialog (`choose file` or
            // a `display alert`) having had focus. The popover's own
            // `Focused(false)` handler runs on the *next* event-loop turn —
            // any such event raised while the dialog was up is only
            // processed once this synchronous callback returns — so
            // resetting the clock here (not before the dialog) is what
            // actually keeps the sheet from hiding right after the reload
            // above finally lands.
            ctx.shown_at.set(Instant::now());
        });
    }
    {
        // Edit a plugin's manifest in the user's default text editor. This
        // process can't be told when the external editor saves/closes (`open
        // -t` returns immediately), so there is no reload here — the settings
        // sheet re-reads every manifest from disk the next time it is opened
        // (see the `settings-open` rising-edge check in the fast timer below).
        let ctx = ctx.clone();
        app.on_edit_plugin(move |id| {
            ctx.shown_at.set(Instant::now()); // the editor window steals focus
            let dir = seed::plugins_dir();
            match find_plugin_manifest_path(&dir, id.as_ref()) {
                Some(path) => open_in_text_editor(&path, &ctx.spawned_helpers),
                None => diag::line(format!(
                    "edit-plugin: no manifest file found for id \"{id}\""
                )),
            }
        });
    }
    {
        let ctx = ctx.clone();
        app.on_remove_plugin(move |id| {
            let id = id.to_string();
            let confirmed = confirm_remove_plugin(&id);
            // The confirm dialog has already closed (confirmed or not) by
            // the time this call returns — reset the clock now, not before,
            // so a `Focused(false)` queued while it had focus (processed
            // only once this callback returns control to the event loop)
            // doesn't hide the sheet on the very next tick.
            ctx.shown_at.set(Instant::now());
            if !confirmed {
                return; // Cancel, closed, or no dialog at all — never destructive by default
            }
            let dir = seed::plugins_dir();
            match find_plugin_manifest_path(&dir, &id) {
                Some(path) => {
                    match std::fs::remove_file(&path) {
                        // `NotFound` lands in the same place as `Ok`: the
                        // file removed by hand between `find` and `remove` is
                        // gone either way, and the cleanup below is owed to
                        // both.
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        // Any other failure means the file is still there —
                        // the plugin is not removed, so its config keys,
                        // cache and lockfile record must all stay. Wiping
                        // them while the manifest remains would resurrect the
                        // plugin on the next reload with its config reset.
                        Err(e) => {
                            diag::line(format!(
                                "could not remove plugin manifest {}: {e}",
                                path.display()
                            ));
                            return;
                        }
                    }
                    // The parseable manifest is gone — but `find` matches by
                    // *parsed id*, not by name, so it may have lived under a
                    // filename other than `<id>.toml` and left a broken file
                    // at the conventional name behind. That remnant dead-ends
                    // a later Install of this id (`install_write` refuses to
                    // clobber, and no plugin row is left to remove it from) —
                    // sweep it too. And a remnant that *cannot* be removed
                    // keeps the record the same way the `None` arm rules:
                    // the file might yet parse as this id, and wiping the
                    // config while it survives would resurrect the plugin
                    // with its settings reset.
                    if !remove_unparsable_remnant(&dir, &id) {
                        return;
                    }
                }
                // No *parseable* file carries this id — but
                // `find_plugin_manifest_path` matches by parsed id, so a
                // manifest left under `<id>.toml` that no longer parses (a
                // half-finished edit saved over itself) answers `None` here
                // the same as a genuinely deleted one. Left behind, that
                // file dead-ends a later Install of this id —
                // `install_write` refuses to clobber — with no row left to
                // remove it from. And a remnant that *cannot* be removed
                // keeps the whole record: wiping config keys while the file
                // stays would resurrect the plugin with its settings reset
                // if the file ever parses again — the same rule the `Some`
                // arm's early return already applies to a manifest.
                None => {
                    if !remove_unparsable_remnant(&dir, &id) {
                        return;
                    }
                    diag::line(format!(
                        "remove-plugin: no manifest file found for id \"{id}\" — already gone"
                    ))
                }
            }
            // The file is gone (by us, by the user, or it already was):
            // drop this plugin's registry provenance record, if any — see
            // `remove_lockfile_entry`'s own docs for why a later reinstall
            // of the same id must not be diffed against a now-deleted
            // file's stale origin_sha256.
            remove_lockfile_entry(&registry::lockfile_path(), &id);
            // Drop this plugin's generic `plugin.<id>.*` config keys (enabled
            // / ping / surface.* / option.*) — leaving them behind would
            // survive forever and silently apply to a future plugin that
            // happens to reuse this id. Never touches the well-known
            // codex/claude bridge keys — see `config::remove_plugin_keys`.
            config::remove_plugin_keys(&id);
            ctx.cache.borrow_mut().remove(&id);
            ctx.fetching.borrow_mut().remove(&id);
            // The two statics keyed by plugin id are the only in-memory
            // state `reload_and_fetch` does not rebuild (it drops the
            // engine instances everything else lives in). A leftover probe
            // entry would let a same-id reinstall ride a verdict — or an
            // `in_flight` flag — recorded for the removed copy; a leftover
            // `PING_NET_DOWN` tombstone would swallow that reinstall's
            // first genuine "unreachable" note.
            if let Some(probes) = PING_PROBE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
            {
                probes.remove(&id);
            }
            if let Some(down) = PING_NET_DOWN
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
            {
                down.retain(|(plugin_id, _)| plugin_id != &id);
            }
            // `reload_and_fetch` already refreshed the plugin-manager rows —
            // see `on_add_plugin`'s identical comment above.
            reload_and_fetch(
                &ctx.plugins,
                &ctx.fetching,
                &ctx.plugin_model,
                &ctx.plugin_tx,
                &ctx.projection_cache,
            );
            if let Some(app) = ctx.weak.upgrade() {
                refresh_model(
                    &app,
                    &ctx.model,
                    &ctx.plugins.borrow(),
                    &ctx.cache,
                    &ctx.window_models,
                    &ctx.balance_models,
                    Projection {
                        hist: &ctx.history,
                        cache: &ctx.projection_cache,
                    },
                );
                sync_tray_indicator(
                    &ctx.tray,
                    app.get_menu_bar_text(),
                    &ctx.plugins.borrow(),
                    &ctx.cache,
                    &ctx.tray_key,
                );
                // Not routed through `refresh_all`: `reload_and_fetch` above
                // already did its plugin-manager half. Removing the last
                // `[history]` provider must still hide the Activity card,
                // same as every other path that changes the provider set.
                sync_activity(&app, &ctx);
            }
        });
    }
    {
        let ctx = ctx.clone();
        app.on_open_plugins_folder(move || {
            ctx.shown_at.set(Instant::now()); // Finder/the file manager steals focus
            open_in_file_manager(&seed::plugins_dir(), &ctx.spawned_helpers);
        });
    }
}

/// "Check updates" (manual, user-triggered — never on a timer or at launch,
/// see `docs/PLUGIN-ARCHITECTURE.md`'s Transport section), Install, and
/// Update. Every network fetch runs on a background thread so it can never
/// freeze the popover, and its result is drained on the UI thread in
/// [`run_fast_timer`] (`apply_registry_check`, `handle_install_outcome`),
/// the same idiom [`wire_ui_callbacks`]'s own plugin-fetch channel uses.
fn wire_registry_callbacks(app: &AppWindow, ctx: &Ctx) {
    {
        let ctx = ctx.clone();
        app.on_check_updates(move || {
            // A check already running answers for this click too — its
            // result is on the way regardless of how many more times the
            // button is pressed before it arrives.
            if ctx.registry_checking.replace(true) {
                return;
            }
            if let Some(app) = ctx.weak.upgrade() {
                app.set_registry_status(RegistryStatus::Checking); // flips the button to "Checking…"
            }
            let tx = ctx.registry_tx.clone();
            // Snapshotted here, on the UI thread, rather than handing the
            // worker thread `plugins` itself: `Rc<RefCell<…>>` is not `Send`,
            // and reading it from another thread would race whatever else
            // touches it on this one. Only `(id, version)` — the file read
            // and sha256 that turn this into `hash_installed_manifests`'s
            // full triples happen entirely on the worker thread below.
            let installed: Vec<(String, String)> = ctx
                .plugins
                .borrow()
                .iter()
                .map(|m| (m.id.clone(), m.version.clone()))
                .collect();
            // `Builder::spawn`, not `thread::spawn`: the latter panics if the OS
            // won't hand out a thread, and by then `registry-status` is already
            // "checking…" with nothing left to ever move it off that — the same
            // failure mode `spawn_plugin_fetch`'s own doc comment describes.
            let spawned = std::thread::Builder::new().spawn(move || {
                let guard = RegistryCheckGuard { tx: Some(tx) };
                let dir = seed::plugins_dir();
                let hashed = hash_installed_manifests(&dir, &installed);
                let broken = unparsable_manifest_files(&dir);
                guard.finish(fetch_registry_index(DEFAULT_REGISTRY_URL, hashed, broken));
            });
            if spawned.is_err() {
                // No thread means no result will ever arrive on `registry_rx`
                // to clear the flag below — clear it here instead, or every
                // click after this one would be refused for good.
                ctx.registry_checking.set(false);
                if let Some(app) = ctx.weak.upgrade() {
                    app.set_registry_status(RegistryStatus::ErrNetwork);
                    app.set_registry_error(ss("Could not start the update check"));
                }
            }
        });
    }
    {
        // Install a not-yet-installed registry plugin (its id comes off a
        // `registry-new` row). The `RegistryEntry` itself comes from the last
        // successful "Check updates" — an install click with no cached index
        // (or for an id that check no longer lists) is a no-op, since there
        // is nothing to fetch a manifest from.
        let ctx = ctx.clone();
        app.on_install_plugin(move |id| {
            let id = id.to_string();
            let Some(entry) = ctx
                .registry_index_cache
                .borrow()
                .as_ref()
                .and_then(|idx| idx.plugins.iter().find(|e| e.id == id).cloned())
            else {
                diag::line(format!(
                    "install-plugin: no cached registry entry for id \"{id}\" \
                     (run Check updates again)"
                ));
                return;
            };
            if !ctx.registry_busy.borrow_mut().insert(id.clone()) {
                return; // an install/update for this id is already in flight
            }
            set_registry_row_status(&ctx.registry_model, &id, InstallStatus::Installing, "");
            let tx = ctx.install_tx.clone();
            // `Builder::spawn`, not `thread::spawn`: the latter panics if the OS
            // won't hand out a thread, landing here after `registry_busy` and the
            // row's status both went up and before anything exists to take
            // either down again — the identical failure `spawn_plugin_fetch`'s
            // own doc comment describes.
            let spawned = std::thread::Builder::new().spawn(move || {
                let guard = RegistryGuard {
                    kind: PendingKind::Install,
                    entry: Some(entry.clone()),
                    tx: Some(tx),
                };
                let outcome = fetch_and_verify_manifest(DEFAULT_REGISTRY_URL, &entry);
                guard.finish(outcome);
            });
            if spawned.is_err() {
                ctx.registry_busy.borrow_mut().remove(&id);
                set_registry_row_status(
                    &ctx.registry_model,
                    &id,
                    InstallStatus::Failed,
                    "could not start the install",
                );
            }
        });
    }
    {
        // Update an already-installed plugin (its id is `PluginRow.id`,
        // whatever the plugin's *installed* id is — the entry that produced
        // it is looked up by that same id in the cached index).
        let ctx = ctx.clone();
        app.on_update_plugin(move |id| {
            let id = id.to_string();
            let Some(entry) = ctx
                .registry_index_cache
                .borrow()
                .as_ref()
                .and_then(|idx| idx.plugins.iter().find(|e| e.id == id).cloned())
            else {
                diag::line(format!(
                    "update-plugin: no cached registry entry for id \"{id}\" \
                     (run Check updates again)"
                ));
                return;
            };
            if !ctx.registry_busy.borrow_mut().insert(id.clone()) {
                return; // an install/update for this id is already in flight
            }
            set_plugin_update_status(
                &ctx.plugin_model,
                &ctx.plugins,
                &id,
                UpdateStatus::Updating,
                "",
            );
            let tx = ctx.install_tx.clone();
            // `Builder::spawn`, not `thread::spawn` — see the identical comment
            // on the Install side above.
            let spawned = std::thread::Builder::new().spawn(move || {
                let guard = RegistryGuard {
                    kind: PendingKind::Update,
                    entry: Some(entry.clone()),
                    tx: Some(tx),
                };
                let outcome = fetch_and_verify_manifest(DEFAULT_REGISTRY_URL, &entry);
                guard.finish(outcome);
            });
            if spawned.is_err() {
                ctx.registry_busy.borrow_mut().remove(&id);
                set_plugin_update_status(
                    &ctx.plugin_model,
                    &ctx.plugins,
                    &id,
                    UpdateStatus::Failed,
                    "could not start the update",
                );
            }
        });
    }
}

/// Fast: drain tray/menu events + collect finished plugin fetches, every
/// 80ms. Takes the three receivers this app only ever has one of each of
/// (an `mpsc::Receiver` is not `Clone`) and the tray menu [`setup_tray`]
/// built, since this is the only other place either is read from. `main`
/// must keep the returned [`Timer`] alive for the rest of the run.
fn run_fast_timer(
    app: &AppWindow,
    ctx: &Ctx,
    tray_menu: TrayMenu,
    plugin_rx: mpsc::Receiver<(String, u64, Vec<ProviderReading>)>,
    registry_rx: mpsc::Receiver<RegistryCheckMsg>,
    install_rx: mpsc::Receiver<(PendingKind, RegistryEntry, InstallOutcome)>,
) -> Timer {
    let event_timer = Timer::default();
    let weak = app.as_weak();
    let ctx = ctx.clone();
    // Rising-edge state for the "settings sheet just opened" reload
    // below — a plain `Cell`, mirroring `tick_timer`'s own `ticks` Cell.
    let settings_open_prev = Cell::new(false);
    event_timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
        let Some(app) = weak.upgrade() else { return };

        // Reap any helper process (file manager, text editor) that has
        // exited since the last tick — see `SpawnedHelpers`'s own doc for
        // why this can't just be `.status()` on this thread (it's the UI
        // thread) or a `SIGCHLD` `SIG_IGN` (this app also reads the exit
        // status of other children it *does* wait on, e.g. `security`,
        // which `SIG_IGN` would break).
        reap_spawned_helpers(&ctx.spawned_helpers);

        // The settings sheet has no Rust-side "opened" callback (frozen
        // Slint contract: `settings-open` is a plain `in-out` property
        // toggled directly by the gear/Close buttons — see
        // `ui/app.slint`). Polling it here and reacting to the
        // false→true edge is what picks up a manifest edited in the
        // external `edit-plugin` text editor (or dropped by hand into
        // the plugins folder) without needing that process to notify
        // this one. Manifests-only, deliberately no fetch — see
        // `reload_manifests_only`'s docs.
        let settings_open_now = app.get_settings_open();
        if settings_open_now && !settings_open_prev.get() {
            reload_manifests_only(&ctx.plugins, &ctx.plugin_model, &ctx.projection_cache);
        }
        settings_open_prev.set(settings_open_now);

        // Plugin fetch results.
        let mut got = false;
        while let Ok((id, generation, plugin_readings)) = plugin_rx.try_recv() {
            // A result whose generation no longer matches what `fetching`
            // has on record for this id: past `FETCH_PATIENCE` this app
            // now waits rather than replaces (`Admission::Stalled`),
            // so a live entry's generation never actually changes out
            // from under an outstanding fetch any more — this is instead
            // the plugin having been removed (or removed and reinstalled)
            // while an old fetch for it was still running. Dropping it
            // keeps that late arrival from clearing the in-flight mark of
            // whatever fetch is current now, and from overwriting a newer
            // reading with an older one.
            if !result_is_current(ctx.fetching.borrow().get(&id).copied(), generation) {
                continue;
            }
            ctx.fetching.borrow_mut().remove(&id);
            // Drop a result for a plugin disabled (or removed) while its
            // fetch was in flight, so a late landing can't resurface it.
            // `is_some_and` over the borrowed `find` rather than
            // `.cloned()` first: the temporary `Ref` still lives to the
            // end of this expression, so nothing here needs to deep-clone
            // a whole `PluginManifest` just to read one `bool` out of it.
            let keep = ctx
                .plugins
                .borrow()
                .iter()
                .find(|m| m.id == id)
                .is_some_and(plugin_enabled);
            if keep {
                // Before the insert, while the previous reading is still
                // there to compare against — see `credentials_just_lost`.
                for r in credentials_just_lost(
                    ctx.cache
                        .borrow()
                        .get(&id)
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                    &plugin_readings,
                ) {
                    diag::line(format!(
                        "{} ({}) was on screen a moment ago and is hidden now: its \
                         credential chain came up empty. The row returns when a \
                         credential does.",
                        r.name, r.id
                    ));
                }
                ctx.cache.borrow_mut().insert(id, plugin_readings);
                got = true;
            }
        }

        // "Check updates" results.
        while let Ok(msg) = registry_rx.try_recv() {
            // This reply is what the guard in `on_check_updates` was
            // waiting for — cleared before `apply_registry_check` so a
            // status callback it triggers can turn straight around into
            // another check rather than finding one still "in flight".
            ctx.registry_checking.set(false);
            apply_registry_check(
                &app,
                msg,
                &ctx.plugins,
                &ctx.plugin_model,
                &ctx.registry_model,
                &ctx.registry_index_cache,
                &ctx.last_registry_check,
            );
        }

        // Install/Update fetch+verify results. The trust dialog (when
        // required) and the actual disk write both happen here, on the
        // UI thread — same idiom as `confirm_remove_plugin` blocking this
        // thread on a native dialog.
        while let Ok((kind, entry, outcome)) = install_rx.try_recv() {
            ctx.registry_busy.borrow_mut().remove(&entry.id);
            if handle_install_outcome(
                kind,
                entry,
                outcome,
                &ctx.plugins,
                &ctx.plugin_model,
                &ctx.registry_model,
            ) {
                reload_and_fetch(
                    &ctx.plugins,
                    &ctx.fetching,
                    &ctx.plugin_model,
                    &ctx.plugin_tx,
                    &ctx.projection_cache,
                );
                got = true;
            }
            // Every path through `handle_install_outcome` may have shown
            // a native dialog (trust confirmation) that stole focus —
            // reset unconditionally, mirroring
            // `plugin-option-changed`'s own "costs nothing" comment.
            ctx.shown_at.set(Instant::now());
        }

        if got {
            refresh_model(
                &app,
                &ctx.model,
                &ctx.plugins.borrow(),
                &ctx.cache,
                &ctx.window_models,
                &ctx.balance_models,
                Projection {
                    hist: &ctx.history,
                    cache: &ctx.projection_cache,
                },
            );
            sync_tray_indicator(
                &ctx.tray,
                app.get_menu_bar_text(),
                &ctx.plugins.borrow(),
                &ctx.cache,
                &ctx.tray_key,
            );
            // Not routed through `refresh_all`: `reload_and_fetch` above
            // already did its plugin-manager half. Installing or updating a
            // provider from the registry must show the Activity card the
            // moment it lands, same as every other path that changes the
            // provider set.
            sync_activity(&app, &ctx);
        }

        drain_tray_clicks(&app, &ctx);

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == tray_menu.refresh_id {
                spawn_all_plugin_fetches(
                    &ctx.plugins.borrow(),
                    &ctx.plugin_tx,
                    &ctx.fetching,
                    Instant::now(),
                );
                refresh_model(
                    &app,
                    &ctx.model,
                    &ctx.plugins.borrow(),
                    &ctx.cache,
                    &ctx.window_models,
                    &ctx.balance_models,
                    Projection {
                        hist: &ctx.history,
                        cache: &ctx.projection_cache,
                    },
                );
                sync_tray_indicator(
                    &ctx.tray,
                    app.get_menu_bar_text(),
                    &ctx.plugins.borrow(),
                    &ctx.cache,
                    &ctx.tray_key,
                );
            } else if event.id == tray_menu.autostart_id {
                let actual = autostart::set(tray_menu.autostart_item.is_checked());
                tray_menu.autostart_item.set_checked(actual);
                app.set_autostart(actual);
            } else if event.id == tray_menu.menubar_id {
                let enabled = tray_menu.menubar_item.is_checked();
                config::set_menu_bar_text(enabled);
                app.set_menu_bar_text(enabled);
                sync_tray_indicator(
                    &ctx.tray,
                    enabled,
                    &ctx.plugins.borrow(),
                    &ctx.cache,
                    &ctx.tray_key,
                );
            } else if event.id == tray_menu.quit_id {
                let _ = slint::quit_event_loop();
            }
        }
    });
    event_timer
}

/// Slow: tick the countdowns every second; re-fetch each plugin on its own
/// `refresh_secs` cadence, and auto-ping shortly after a 5-hour window
/// resets. `main` must keep the returned [`Timer`] alive for the rest of
/// the run.
fn run_slow_timer(
    app: &AppWindow,
    ctx: &Ctx,
    #[cfg(feature = "history")] history_rx: mpsc::Receiver<tickover::history::store::HistoryStore>,
) -> Timer {
    let tick_timer = Timer::default();
    let weak = app.as_weak();
    let ctx = ctx.clone();
    #[cfg(feature = "history")]
    let history_rx = history_rx;
    let ticks = Cell::new(0u32);
    // Rate-limits the "slow tick" log below to one line per 10 minutes — a
    // tick over budget tends to repeat (the same expensive path runs again
    // next second), and logging every one of them would just be noise on
    // top of the slowdown it's reporting.
    let last_slow_tick_logged = Cell::new(None::<Instant>);
    tick_timer.start(
        TimerMode::Repeated,
        Duration::from_millis(1000),
        move || {
            let tick_started = Instant::now();
            let Some(app) = weak.upgrade() else { return };
            let n = ticks.get().wrapping_add(1);
            ticks.set(n);

            // Bumped every tick, whether or not this one actually spawns
            // a fetch — see its own doc for why a shared, continuously
            // rotating pass rather than a bump only where a spawn is
            // decided below is both simpler and sufficient: a
            // tray-click-triggered fetch between ticks still reads
            // whatever pass the last tick set, and that changes every
            // second regardless.
            auth::begin_fetch_pass();

            for m in ctx.plugins.borrow().iter() {
                if scheduler::due(n, m.refresh_secs) {
                    spawn_plugin_fetch(
                        m,
                        active_surface_ids(m),
                        plugin_options(m),
                        &ctx.plugin_tx,
                        &ctx.fetching,
                        Instant::now(),
                    );
                }
            }

            // Local usage history: the scan worker sends its own freshly
            // committed store rather than a bare notification — installing
            // it here is the only thing this thread does, so it never
            // parses `days.jsonl` itself. Several commits can land in one
            // tick (a cold corpus scans in several 8-pass rounds); only the
            // last is worth installing, so the drain keeps that one and
            // throws the rest away. Rescans run on a slow cadence of their
            // own: the scanner is incremental, but every pass still stats
            // the provider trees.
            #[cfg(feature = "history")]
            {
                let mut latest = None;
                while let Ok(store) = history_rx.try_recv() {
                    latest = Some(store);
                }
                if let Some(store) = latest {
                    *ctx.history.borrow_mut() = Some(store);
                    ctx.projection_cache.borrow_mut().clear();
                    sync_activity(&app, &ctx);
                } else if scan_ended_without_a_store(
                    app.get_activity().scanning,
                    ctx.history_io
                        .busy
                        .load(std::sync::atomic::Ordering::Relaxed),
                ) {
                    // A scan that ended with nothing to install (no history
                    // directory yet, a lock that could not be taken, a
                    // commit failure, a panic mid-scan) still clears `busy`
                    // — but sends nothing here to notice it. Without this,
                    // the card is left showing "scanning…" until some
                    // unrelated event (a range toggle, the next scan's own
                    // successful commit) happens to call `sync_activity`.
                    sync_activity(&app, &ctx);
                }
                if n % 120 == 17 {
                    spawn_history_scan(&ctx);
                }
            }

            // Built once and threaded through the rest of this tick —
            // `refresh_model_from`, `sync_tray_indicator_from`, and the
            // ping loop below all read the same `current` rather than
            // each rebuilding it from `cache` for itself. `current_reported`
            // travels with it for the same reason — both read `ctx.cache`
            // as it stood at this exact moment.
            let current = readings(&ctx.plugins.borrow(), &ctx.cache.borrow());
            let current_reported = every_enabled_plugin_has_reported(
                &ctx.plugins.borrow(),
                &ctx.cache.borrow(),
                plugin_enabled,
            );

            // Rebuilding the Slint model is skipped while the popover is
            // not on screen — the common case for a menu-bar app — since
            // nothing can see the result until it is shown again, and
            // that path (below, and every explicit open elsewhere in this
            // file) already calls `refresh_model`/`refresh_model_from`
            // itself right before showing it. Everything else in this
            // tick — the tray icon, the seen-window registry, the auto-
            // ping loop — runs unconditionally: they are either always on
            // screen (the tray) or work whether or not anyone is looking
            // at the panel right now (the headline feature of this app is
            // pinging a window while the popover stays closed).
            if should_refresh_panel(app.window().is_visible(), false) {
                refresh_model_from(
                    &app,
                    &ctx.model,
                    &ctx.plugins.borrow(),
                    ReadingsPass {
                        current: &current,
                        reported: current_reported,
                    },
                    &ctx.window_models,
                    &ctx.balance_models,
                    Projection {
                        hist: &ctx.history,
                        cache: &ctx.projection_cache,
                    },
                );
                // The renderer announces a change once per frame it draws, so
                // a model written while that announcement was lost (see
                // `present_popover`) leaves the frame behind for good.
                // Requesting one every tick the panel is on screen bounds any
                // such stall to a second.
                app.window().request_redraw();
            }
            // Cheap no-op unless data, theme, or the toggle actually changed.
            sync_tray_indicator_from(&ctx.tray, app.get_menu_bar_text(), &current, &ctx.tray_key);

            let now = now_unix();

            // A second launch can't put a window on screen — it exits before
            // it has one — so it leaves a note instead, and this instance
            // answers the click that started it. Without this, launching the
            // app while it is already running does nothing whatsoever, which
            // looks exactly like an app that failed to start. Consumed
            // unconditionally — see `show_request_action`'s own doc for why
            // a visible window still gets something done for it, not
            // nothing, now that this branches on it instead of `!visible`.
            let show_requested = platform::take_show_request();
            match show_request_action(show_requested, app.window().is_visible()) {
                ShowRequestAction::None => {}
                ShowRequestAction::Raise => {
                    // Already on screen, just possibly buried — dock mode,
                    // another app in front — so bring it forward rather
                    // than run the present-and-place sequence a hidden
                    // window needs.
                    use slint::winit_030::WinitWindowAccessor;
                    app.window().with_winit_window(|w| w.focus_window());
                    platform::activate_app();
                }
                ShowRequestAction::Present => {
                    // The gate above skipped `refresh_model_from` for
                    // exactly this window (hidden when this tick started) —
                    // force it now, with the same `current`, so the popover
                    // this is about to show is not a tick behind.
                    if should_refresh_panel(app.window().is_visible(), true) {
                        refresh_model_from(
                            &app,
                            &ctx.model,
                            &ctx.plugins.borrow(),
                            ReadingsPass {
                                current: &current,
                                reported: current_reported,
                            },
                            &ctx.window_models,
                            &ctx.balance_models,
                            Projection {
                                hist: &ctx.history,
                                cache: &ctx.projection_cache,
                            },
                        );
                    }
                    present_popover(
                        &app,
                        &ctx.anchor,
                        &ctx.shown_at,
                        &ctx.pending_position,
                        Shown::ByAnythingElse,
                    );
                }
            }

            // Keep "· checked <registry-checked-at>" live (Slint only ever
            // sees whatever string Rust last set — see the property's own
            // doc comment in `ui/app.slint`) — only meaningful once a check
            // has actually completed (`RegistryStatus::UpToDate` or
            // `::Results`; idle/checking/error render their own line
            // instead).
            if let Some(checked) = ctx.last_registry_check.get() {
                let status = app.get_registry_status();
                if matches!(status, RegistryStatus::UpToDate | RegistryStatus::Results) {
                    app.set_registry_checked_at(ss(relative_checked_at(
                        now.saturating_sub(checked),
                    )));
                }
            }

            // Auto-ping a plugin's first-surface 5-hour window while it sits
            // empty (opt-in per plugin, one ping per window — see
            // [`ping_due`] for why this is a state and not an edge). Only
            // an enabled plugin arms it — a disabled one is skipped even if it
            // still declares `[ping]`.
            //
            // Remember the newest reset every provider states, while it is
            // still stating one: once a window empties, a provider like Codex
            // reports it not at all, and the registry is then the only record
            // of where its boundary was. Runs before the ping loop below and
            // outside its `[ping]` filter, so the boundary is there for the
            // panel's hysteresis and for a ping toggle switched on later —
            // under that filter, a manifest without a `[ping]` section (every
            // third-party one) recorded nothing at all.
            //
            // Scoped because the borrow is held across a loop rather than for a
            // single statement. Nothing else in this tick takes the manifest
            // set mutably today; a reload added later (`*plugins.borrow_mut() =
            // load_plugins()`, as the settings sheet does) would panic rather
            // than fail to compile, so the block keeps the region it could
            // happen in as small as the loop that needs it.
            {
                let ps = ctx.plugins.borrow();
                let written = record_seen_windows(&ps, &current, now);
                for m in ps.iter().filter(|m| {
                    (m.ping.is_some() || !m.window_ping.is_empty()) && plugin_enabled(m)
                }) {
                    // The filter above already established `plugin_enabled(m)`;
                    // passed as `true` rather than asked a second time. Checked
                    // before either lookup below so a plugin whose ping toggle
                    // is off never pays for `seen_window_for`/`ping_window`.
                    if !plugin_ping_armed(true, config::plugin_ping(&m.id)) {
                        continue;
                    }
                    // A lapsed token, or a bare 401, renews itself the
                    // same way an empty window does — by running
                    // `[ping]` — but the trigger is a surface's own
                    // reading, not a boundary this loop would otherwise
                    // compute. Only a surface whose auth chain declares
                    // a token expiry (`SurfaceConfig::
                    // declares_token_expiry`) is consulted: Claude's
                    // `desktop` surface, say, carries its own separate
                    // token that `[ping]`'s binary never touches, so it
                    // is skipped here even though its plugin's `[ping]
                    // renews_token` is true. Every eligible surface is
                    // classified, not just the first with a signal (see
                    // `classify_renewal_across_surfaces`'s own doc for
                    // why one plugin can have two independently-lapsing
                    // tokens at once) — ahead of the window ping below,
                    // since a surface whose token has lapsed reports no
                    // window at all while it is down (`reading.fail`
                    // clears them), which is exactly the state
                    // `first_surface_reading_id`/`ping_window` below
                    // would otherwise skip silently.
                    let renewal_wanted = m.ping.as_ref().is_some_and(|p| p.renews_token);
                    let surfaces =
                        m.surface
                            .iter()
                            .filter(|s| s.declares_token_expiry())
                            .map(|s| {
                                let id = surface_reading_id(&m.id, &s.id);
                                let renewal =
                                    current.iter().find(|r| r.id == id).map(|r| r.token_renewal);
                                (id, renewal)
                            });
                    // Shares `PING_MIN_INTERVAL_SECS`'s floor with the
                    // window ping below, plus its own backoff on top: ten
                    // minutes apart for the first `RENEWAL_FAST_ATTEMPTS`
                    // failed attempts at one distinct token *per surface*
                    // (`LAST_RENEWED_FOR` is keyed by surface reading id, not
                    // by plugin — two renewal-eligible surfaces on one
                    // plugin lapsing independently each run their own
                    // schedule rather than overwriting one another's), an
                    // hour apart past that — and only while a run keeps
                    // ending without success; a run that exits 0 stops at
                    // one, the same once-per-token bound as before. Never
                    // abandoned: a token the CLI genuinely cannot renew is
                    // still retried, an hour apart, for as long as it stays
                    // unrenewed. Silent when suppressed — logging it would
                    // repeat every tick for exactly the token this exists to
                    // stop pinging about.
                    //
                    // `credit_renewal` runs *before* `spawn_hello`, not
                    // after: `Command::spawn`'s own failure is reported
                    // asynchronously, on a background thread, and can
                    // otherwise land before this thread gets around to
                    // crediting anything — see `credit_renewal`'s own
                    // doc for why crediting first is the one ordering
                    // that can't lose the retry. A missing `[ping]` binary
                    // (`ping_binary` returning `None`) is caught before any
                    // of that runs at all, so there is nothing to undo;
                    // `spawn_hello` returning `false` once the binary *is*
                    // resolved means nothing will ever run to notice the
                    // credit already made, so `run_renewal_ping` undoes it
                    // itself; `continue` (skipping the window-ping path
                    // below) only follows an actual spawn — a renewal
                    // merely on cooldown, one whose binary is missing, or
                    // one that failed to even start, must never suppress
                    // the one ping that plugin can still fire this tick.
                    // Read once for this whole iteration, not once per use
                    // below: nothing between here and `set_plugin_pinged_at`
                    // moves it, and `config`'s own cache makes a second ask
                    // cheap but not free.
                    let pinged_at = config::plugin_pinged_at(&m.id);
                    let due = if renewal_wanted {
                        classify_renewal_across_surfaces(surfaces, pinged_at, now, last_renewed_for)
                    } else {
                        None
                    };
                    if let Some((surface_key, renewal)) = due {
                        let ping = m
                            .ping
                            .as_ref()
                            .expect("a renewal is only wanted when `[ping]` is declared");
                        // This gate is asked every tick a renewal stays due —
                        // see `ping_network_gate`'s own doc for why that is
                        // fine (the resolve, not the ask, is what's cached).
                        // Neither `pinged_at` nor `LAST_RENEWED_FOR` has been
                        // touched yet, so `Pending` or `Unreachable` cost
                        // nothing here: this renewal is still due exactly as
                        // it is now, and fires on whichever later tick
                        // finally sees the host resolve.
                        if ping_network_gate(&m.id, ping_host(m).as_deref())
                            != PingNetwork::Reachable
                        {
                            continue;
                        }
                        if run_renewal_ping(&m.id, ping, surface_key, renewal, now) {
                            continue;
                        }
                    }
                    let Some(first_id) = first_surface_reading_id(m) else {
                        continue;
                    };
                    // `[ping]`: the primary window of the first surface, under
                    // the plugin's one `pinged_at`. A manifest that pings only
                    // through `[[window_ping]]` declares none.
                    'primary: {
                        let Some(ping) = m.ping.as_ref() else {
                            break 'primary;
                        };
                        // `written` first — `record_seen_windows` just above may have
                        // recorded exactly this window on this very tick, and
                        // `seen_window_for` would otherwise reread and reparse
                        // `config.json` to learn what this loop's own caller already
                        // knows (that write is what invalidated `config`'s cache in
                        // the first place). Falling back to `seen_window_for` with
                        // `m`, not a lookup by reading id: this loop already holds
                        // the manifest, and the registry key is namespaced by the
                        // *owner's* id, so asking with `m` reads exactly the key
                        // `record_seen_windows` wrote for it. Going back through
                        // the reading id would run `owning_manifest` again only to
                        // have it answer `None` for a reading id two manifests both
                        // claim — costing this provider its auto-ping over a
                        // collision the panel is right to be cautious about and the
                        // ping need not be.
                        let Some(primary_key) = primary_window_key(m) else {
                            break 'primary;
                        };
                        let seen_window = written
                            .get(&(m.id.clone(), first_id.clone(), primary_key.clone()))
                            .copied()
                            .or_else(|| seen_window_for(m, &first_id, &primary_key));
                        let Some(window) = ping_window(
                            m,
                            current.iter().find(|r| r.id == first_id),
                            seen_window.as_ref().and_then(|s| s.period_minutes),
                        ) else {
                            break 'primary;
                        };
                        let seen = seen_window.map_or(0, |s| s.at);
                        if !ping_due(
                            window.used_percent,
                            window.resets_at,
                            window.period_minutes,
                            seen,
                            pinged_at,
                            now,
                        ) {
                            break 'primary;
                        }
                        // This gate is asked every tick the window stays due —
                        // see `ping_network_gate`'s own doc for why that is fine
                        // (the resolve, not the ask, is what's cached).
                        // `pinged_at` is still untouched at this point, so
                        // `Pending` or `Unreachable` cost nothing: this window is
                        // still due, and fires on whichever later tick finally
                        // sees the host resolve.
                        if ping_network_gate(&m.id, ping_host(m).as_deref())
                            != PingNetwork::Reachable
                        {
                            break 'primary;
                        }
                        // Resolved before `set_plugin_pinged_at` below — see
                        // `ping_binary`'s own doc for the window ping's half of
                        // its reasoning: writing `pinged_at` for a run that
                        // never happened would spend this window's one ping on
                        // nothing, silencing it until the window ends. Checking
                        // first means a binary that reappears mid-window still
                        // gets pinged before it does, not only at the next one.
                        let Some(bin) = ping_binary(&m.id, &ping.bin) else {
                            break 'primary;
                        };
                        // Recorded first, and the command run on this same tick. There
                        // is deliberately no delay between the two: a gap is a window
                        // in which the app can be quit with the ping recorded and never
                        // sent, which on-disk state would then remember for good.
                        // `pinged_at_while` hands the stamp back when the run never
                        // started — see its own doc for why that undo matters.
                        pinged_at_while(&m.id, now, || spawn_hello(bin, ping.args.clone(), None));
                    }
                    // `[[window_ping]]`: each named window on the same
                    // surface, each under its own record — see
                    // `run_window_pings`.
                    run_window_pings(m, &first_id, &current, &written, now);
                }
            }

            // A tick that runs long starves repaint — nothing else here
            // notices, so this is the only place that shows it. 200ms is a
            // fifth of the tick's own 1-second period: past that point a
            // once-a-second update starts reading as a stutter rather than
            // a smooth countdown, well before the tick threatens to miss
            // its next period outright.
            let elapsed = tick_started.elapsed();
            if elapsed > Duration::from_millis(200)
                && last_slow_tick_logged
                    .get()
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(600))
            {
                diag::line(format!("slow tick: {} ms", elapsed.as_millis()));
                last_slow_tick_logged.set(Some(Instant::now()));
            }
        },
    );
    tick_timer
}

/// Drain every queued status-item event, applying each left-button release
/// as the panel toggle it asks for. Returns how many left clicks it
/// applied — including ones absorbed or dismissed without a visible toggle,
/// since either still owns the activation its gesture caused.
///
/// Two timers call this: the event timer (its usual owner) and the dock-mode
/// reopen tick, which must settle queued clicks *before* it reads the
/// activation edge — the click and the activation it causes are observable
/// by different pollers, and whichever sees the activation first must still
/// find `tray_click_at` already answered.
fn drain_tray_clicks(app: &AppWindow, ctx: &Ctx) -> usize {
    let mut tray_clicks = 0;
    while let Ok(event) = TrayIconEvent::receiver().try_recv() {
        if let TrayIconEvent::Click {
            button,
            button_state,
            ..
        } = &event
        {
            diag::line(format!("tray event: {button:?} {button_state:?}"));
        }
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state,
            rect,
            ..
        } = event
        {
            *ctx.anchor.borrow_mut() = Some((
                rect.position.x,
                rect.position.y,
                rect.size.width as f64,
                rect.size.height as f64,
            ));
            // The gesture owns its activation from the *press*, not the
            // release: macOS activates the app at mouse-down while the click
            // event only lands on mouse-up, so without marking on Down a
            // reopen tick landing between the two reads the activation edge
            // before the click exists.
            let now = Instant::now();
            ctx.tray_click_at.set(Some(now));
            if button_state == MouseButtonState::Down {
                ctx.tray_press_at.set(Some(now));
                continue;
            }
            if button_state != MouseButtonState::Up {
                continue;
            }
            // This Up completes the gesture: `press_at` is *its* Down's
            // mark, taken so a press cancelled mid-flight cannot answer for
            // it. `None` — a platform delivering Up without Down, or a
            // release whose press never reached us — falls the checks below
            // back to their window heuristics. No staleness bound: a mark
            // that old can never satisfy `mark_pairs_with_press`, so residue
            // answers the same way `None` does.
            let press_at = ctx.tray_press_at.take();
            // Taken whatever the platform, so the mark cannot go
            // stale and answer for a much later click.
            let hidden_at = ctx.hidden_by_focus_at.take();
            let dismissed = TRAY_CLICK_CAN_ARRIVE_AFTER_ITS_OWN_DISMISSAL
                && tray_click_dismissed_panel(hidden_at, press_at, now);
            // And if the activation edge this click caused already opened
            // the panel, the click is that gesture's other half arriving
            // late — absorb it rather than toggling the panel it just
            // opened straight back off. The mark is taken unconditionally:
            // a click on a panel that hid in the meantime must not leave it
            // to answer for the *next* click. (Only dock mode can set it —
            // the reopen tick is the panel's only activation-driven opener,
            // so outside it the mark is simply never `Some` and `absorbed`
            // is dead on purpose.)
            let mark = ctx.opened_by_activation_at.take();
            let absorbed = app.window().is_visible()
                && mark.is_some_and(|at| click_absorbed_by_its_activation(Some(at), press_at, now));
            diag::line(format!(
                "tray click drained: visible={} dismissed={} absorbed={} active={}",
                app.window().is_visible(),
                dismissed,
                absorbed,
                platform::app_is_active()
            ));
            if absorbed {
                // The edge opened the panel before this click's `rect` was
                // known, so re-anchor it under the item actually pressed.
                // The absorb itself already proved this gesture caused the
                // open; in dock mode that open deliberately did *not* move
                // the window, which would otherwise leave the panel at
                // whatever parked position it last had — exactly the "opens
                // somewhere else" this fixes. The cap re-syncs against the
                // click's own monitor — a re-anchor across displays must not
                // size the card for the screen it is leaving.
                sync_providers_cap(app, &ctx.anchor);
                position_popover(app, &ctx.anchor, &ctx.pending_position, Shown::ByTrayClick);
            } else if app.window().is_visible() {
                // Visible — but hanging off this icon, or parked somewhere
                // else? "Click the icon" means "the panel, here": a panel
                // already under the item toggles closed, while one parked
                // away from it (the launch open's fallback spot, or a dock
                // window the user dragged aside) re-anchors — hiding a
                // window the user was not looking at reads as "nothing
                // happened", the click that "did not open" the panel.
                if window_at_anchor(app, &ctx.anchor) {
                    let _ = app.window().hide();
                    // Hidden ends the presentation — no deferred or
                    // settling placement may outlive it into the next one.
                    ctx.pending_position.set(None);
                } else {
                    sync_providers_cap(app, &ctx.anchor);
                    position_popover(app, &ctx.anchor, &ctx.pending_position, Shown::ByTrayClick);
                }
            } else if !dismissed {
                spawn_all_plugin_fetches(
                    &ctx.plugins.borrow(),
                    &ctx.plugin_tx,
                    &ctx.fetching,
                    Instant::now(),
                );
                if should_refresh_panel(app.window().is_visible(), true) {
                    refresh_model(
                        app,
                        &ctx.model,
                        &ctx.plugins.borrow(),
                        &ctx.cache,
                        &ctx.window_models,
                        &ctx.balance_models,
                        Projection {
                            hist: &ctx.history,
                            cache: &ctx.projection_cache,
                        },
                    );
                }
                present_popover(
                    app,
                    &ctx.anchor,
                    &ctx.shown_at,
                    &ctx.pending_position,
                    Shown::ByTrayClick,
                );
            }
            tray_clicks += 1;
        }
    }
    tray_clicks
}

/// Dock mode: clicking the Dock icon of a running app is an app-level
/// reopen that never reaches the winit event loop, so a hidden panel would
/// stay hidden with no way back. Watch the activation flag's rising edge
/// instead — an edge, not the level, so hiding the window while the app is
/// still frontmost doesn't immediately re-present it.
///
/// `panel_target_visibility` resolves each tick to a single target state
/// rather than reacting per event, because several clicks can land inside
/// one interval and their order is not recoverable afterwards.
///
/// Outside dock mode the returned [`Timer`] is simply never started — cheap
/// to always build, so `main` can hold one `Timer` binding for it
/// unconditionally, the same as every other timer here.
fn run_dock_reopen_timer(app: &AppWindow, ctx: &Ctx) -> Timer {
    let reopen_timer = Timer::default();
    if platform::dock_mode() {
        let weak = app.as_weak();
        let ctx = ctx.clone();
        let was_active = Cell::new(platform::app_is_active());
        let handler_ready = Cell::new(false);
        reopen_timer.start(TimerMode::Repeated, Duration::from_millis(120), move || {
            // winit sets the delegate once the loop is running, so keep trying
            // until it exists.
            if !handler_ready.get() {
                handler_ready.set(platform::install_reopen_handler());
            }
            let Some(app) = weak.upgrade() else { return };
            // A status-item click activates the app, and only this drain is
            // what turns it into `tray_click_at` — so it has to run before
            // the edge below is read. Left to the event timer alone, this
            // tick can see the activation first, open the panel for it, and
            // the click then drains and toggles the panel straight back off.
            let tray_clicks = drain_tray_clicks(&app, &ctx);
            let active = platform::app_is_active();
            // The activation this mark answered for is over — whatever
            // opens the panel next belongs to a new gesture, and a mark
            // left standing would absorb that gesture's click instead. A
            // press still in flight keeps it: its Up may yet be the tail of
            // the activation the mark answers for. Residue — a Down whose
            // Up never arrived — can keep it harmlessly: the causal pairing
            // needs the mark within slack of a fresh press, and any Up at
            // all takes it unconditionally.
            if !active && ctx.tray_press_at.get().is_none() {
                ctx.opened_by_activation_at.set(None);
            }
            // An activation the status item caused is that click's business:
            // the tray handler has already toggled the panel, and treating the
            // same click as a Dock reopen would toggle it straight back. A
            // click this tick's own drain applied counts too — its mark is
            // fresh by construction, where the timestamp window could already
            // be spent if the toggle path ran long.
            //
            // Accepted cost: a mark left by a press cancelled before release
            // suppresses a genuine edge (Cmd-Tab, Dock) landing inside the
            // same window — and a suppressed edge is consumed, not deferred,
            // so that activation never opens the panel. Bounded to one
            // activation within ~600ms of the cancelled press; the
            // alternative — not marking on Down — is the bug this fixes.
            let by_tray = tray_clicks > 0
                || activation_owned_by_tray(ctx.tray_click_at.get(), Instant::now());
            let became_active = dock_activation_edge(&was_active, active, by_tray);
            let clicks = platform::take_reopen_requests();
            let visible = app.window().is_visible();

            let want_visible = panel_target_visibility(became_active, clicks, visible);
            if became_active || clicks > 0 || want_visible != visible {
                diag::line(format!(
                    "reopen tick: active={active} by_tray={by_tray} edge={became_active} clicks={clicks} tray_clicks={tray_clicks} visible={visible} want={want_visible}"
                ));
            }
            if want_visible && !visible {
                // The panel was hidden — the tick timer's own gate has been
                // skipping `refresh_model_from` for it — so it must be forced
                // fresh here, the same `should_refresh_panel` idiom every
                // other `present_popover` call site but the startup ones
                // uses, rather than showing whatever the model last held.
                if should_refresh_panel(visible, true) {
                    refresh_model(
                        &app,
                        &ctx.model,
                        &ctx.plugins.borrow(),
                        &ctx.cache,
                        &ctx.window_models,
                        &ctx.balance_models,
                        Projection {
                            hist: &ctx.history,
                            cache: &ctx.projection_cache,
                        },
                    );
                }
                present_popover(
                    &app,
                    &ctx.anchor,
                    &ctx.shown_at,
                    &ctx.pending_position,
                    Shown::ByAnythingElse,
                );
                // An unexplained activation opened this panel: remember
                // when, so the status-item click that caused it, whose event
                // can still be in flight, is absorbed as the same gesture
                // rather than toggling the panel straight back off.
                if became_active && clicks == 0 {
                    ctx.opened_by_activation_at.set(Some(Instant::now()));
                }
            } else if !want_visible && visible {
                let _ = app.window().hide();
                ctx.pending_position.set(None);
            }
        });
    }
    reopen_timer
}

// ── Plugin loading ────────────────────────────────────────────────────────

/// Load every plugin manifest from the plugins directory, in the order
/// `plugin::manifest::load_dir` sorts them (`order`, ties by `id`). A thin,
/// non-test wrapper around [`load_plugins_from`] — see that function's docs
/// for what "pure read" means and why it matters.
fn load_plugins() -> Vec<PluginManifest> {
    load_plugins_from(&seed::plugins_dir())
}

/// Whether this machine has never once decided anything about a built-in
/// manifest — the state [`seed_and_upgrade_builtins`] reads as "seed", and the
/// only state it reads that way.
///
/// `config::builtin_migrated` is written for **every** entry in
/// `seed::BUILTIN_UPGRADES` on the very first call `upgrade_builtin_manifests`
/// ever makes, whatever the outcome for each — delivered, replaced, or left
/// absent (see that function's own doc). So "no marker for any built-in" is
/// not a state a settled install can wander back into by deleting files; the
/// only way to be here is a `config.json` (and thus this whole app) that has
/// never run [`upgrade_builtin_manifests`] at all.
fn truly_fresh_install() -> bool {
    seed::BUILTIN_UPGRADES
        .iter()
        .all(|u| config::builtin_migrated(u.id).is_none())
}

/// The two startup steps that ready the plugins folder, in the order and
/// under the one condition a real launch runs them.
///
/// `seed::seed_if_empty` alone answers "does `dir` hold a `*.toml` at all" —
/// which is exactly what made removing every built-in manifest at once
/// indistinguishable from a folder that had never been seeded: an emptied
/// `dir` and a never-seeded one satisfy `has_any_toml`'s check identically,
/// so seeding fired again and undid the removal. [`truly_fresh_install`] is
/// the question that actually distinguishes them, so it — not
/// `seed_if_empty`'s own directory read — is what gates the call. Once this
/// install is no longer fresh, seeding never runs again for the rest of its
/// life; [`upgrade_builtin_manifests`] is what a settled install relies on
/// from here, including to deliver a built-in shipped for the first time
/// after that install's first launch (`deliver_if_absent`).
///
/// Split out from `main` so a test can run exactly this sequence — the seed
/// step's own bug (or fix) is invisible to a test that calls
/// `upgrade_builtin_manifests` alone, which is exactly how the regression
/// this function fixes went unnoticed by the tests already guarding
/// `upgrade_builtin_manifests`.
///
/// A seed step that could not write *anything at all* (the whole directory
/// is unwritable, say) skips [`upgrade_builtin_manifests`] entirely this
/// launch, rather than letting it read the still-empty `dir` the failure
/// left behind. `codex.toml`/`claude.toml` ship `deliver_if_absent = false`
/// — an install without them is assumed to have removed them on purpose —
/// so `Absent` off an empty `dir` settles their marker for good whether or
/// not a write ever actually ran; a disk full or read-only for one launch
/// would otherwise cost either headline provider every future one. Leaving
/// every marker untouched keeps `truly_fresh_install` true, so the whole
/// sequence — seed included — simply retries next launch.
///
/// A seed step that wrote *some* names and not others (an obstruction at a
/// single built-in's path, in an otherwise writable directory) is not that
/// case: [`seed::SeedOutcome::failed`] names what it could not write, and
/// `upgrade_builtin_manifests` still runs — the names it did write read back
/// as `AlreadyCurrent` and settle normally, and the obstructed one reads as
/// `OnDisk::Unreadable` (something is there, just not a plain file), which
/// `classify_builtin` never settles, so it is retried every later launch
/// exactly as it was this one.
fn seed_and_upgrade_builtins(dir: &std::path::Path) {
    if truly_fresh_install() {
        match seed::seed_if_empty(dir) {
            Ok(outcome) => {
                for (path, e) in &outcome.failed {
                    diag::line(format!("could not seed {}: {e}", path.display()));
                }
            }
            Err(e) => {
                diag::line(format!(
                    "could not seed plugin manifests in {}: {e}",
                    dir.display()
                ));
                return;
            }
        }
    }
    upgrade_builtin_manifests(dir);
}

/// Bring untouched copies of the built-in manifests up to the version this
/// build ships, once per shipped version.
///
/// Seeding only ever fires on a machine with no manifests at all, so without
/// this an existing install keeps whatever it was first given — including a
/// Codex manifest that reads rollout logs whose figures this app now knows to
/// be unreliable. A manifest the user has edited is never touched: their file
/// stays theirs, and the decision is recorded either way so a deliberate
/// rollback isn't quietly undone on the next launch (see
/// `plugin::seed::BUILTIN_UPGRADES`).
fn upgrade_builtin_manifests(dir: &std::path::Path) {
    for upgrade in seed::BUILTIN_UPGRADES {
        // Every launch, not once: the remembered "plan tier -> address" cache
        // is dead weight now that the provider states the address, and there
        // is no version gate worth adding just to run this exactly once.
        // `config::dir`'s rename to Tickover means an install from before it
        // can no longer share this `config.json` with a build still writing
        // this cache — the two live under different config directories now —
        // so this only ever finds something to remove on the first launch
        // after that one-time migration. Costs a read every other time;
        // writes only if the key is actually there.
        config::forget_remembered_accounts(upgrade.id);
        if config::builtin_migrated(upgrade.id).as_deref() == Some(upgrade.to_version) {
            // The decision stands — but say so when there is nothing to show
            // for it. This was the one branch of the loop that wrote no line
            // anywhere: Replace, Delivered and the failed write all speak, and
            // "already settled" was silent, so "why is this provider not in
            // the panel?" had no answer in the log at all. It cost a shipped
            // manifest exactly once, on 22.08: a test run under the real HOME
            // wrote this function's `builtin_migrated` marker into a live
            // install while the manifests it seeded went to a temp dir, which
            // would have kept a shipped manifest from ever being delivered.
            if let Some(note) = decided_yet_absent(dir, upgrade) {
                diag::line(note);
            }
            continue;
        }
        match seed::upgrade_builtin(dir, upgrade) {
            Ok(action) => {
                if action == seed::UpgradeAction::Replace {
                    diag::line(format!(
                        "updated the built-in {} to {}",
                        upgrade.file, upgrade.to_version
                    ));
                }
                // A provider that was not there before, rather than one that
                // changed — worth its own sentence in the log, since what the
                // user will notice is a new section in the panel.
                if action == seed::UpgradeAction::Delivered {
                    diag::line(format!(
                        "added the built-in {} ({})",
                        upgrade.file, upgrade.to_version
                    ));
                }
                // The same sentence at the moment the decision is taken, so
                // the launch that settles it reads like every later one. This
                // is a built-in that ships `deliver_if_absent = false` and
                // isn't there: nothing was written and nothing will be.
                if action == seed::UpgradeAction::Absent {
                    if let Some(note) = decided_yet_absent(dir, upgrade) {
                        diag::line(note);
                    }
                }
                // Something is at this path, but it wasn't a plain,
                // size-bounded, UTF-8 file `upgrade_builtin` could read back —
                // a directory, a FIFO, an oversized file, a dangling symlink.
                // Not settled: whatever is blocking the read may be gone by
                // the next launch (a symlink target that remounts, say), and
                // marking this version's decision made would leave it that
                // way for good even after the obstruction clears.
                if action == seed::UpgradeAction::Unreadable {
                    diag::line(format!(
                        "{}: something is there, but it could not be read as a plugin \
                         manifest — leaving it alone and trying again next launch",
                        upgrade.file
                    ));
                    continue;
                }
                // `upgrade.file` names nothing this build ships — a defect in
                // `BUILTIN_UPGRADES` itself, not a fact about this disk, so
                // retrying it on a later launch cannot change the outcome;
                // settled below like every other decided case.
                if action == seed::UpgradeAction::NoSuchTemplate {
                    diag::line(format!(
                        "{}: no such built-in template shipped in this build \
                         (a defect in tickover's own upgrade table)",
                        upgrade.file
                    ));
                }
                config::set_builtin_migrated(upgrade.id, upgrade.to_version);
            }
            // A write that failed is not a decision: leave the marker unset so
            // the next launch tries again rather than skipping the upgrade for
            // good.
            Err(e) => diag::line(format!(
                "could not update the built-in {}: {e}",
                upgrade.file
            )),
        }
    }
}

/// The line for a built-in this install has settled and has no file for —
/// `None` when the file is there, which is the ordinary case and says nothing.
///
/// Deliberately a **statement, not a warning**. The state is legitimate far
/// more often than not: deleting a delivered manifest is supposed to stick,
/// and `deliver_if_absent` plus the marker exist to make it stick. What the
/// line is for is the case nobody chose — a `config.json` carried to another
/// machine brings its markers along, and `seed_if_empty` stands down as soon
/// as the folder holds any `*.toml` at all, so a single third-party manifest
/// there is enough for the built-ins to never arrive and never be mentioned.
///
/// Every launch rather than once. A note that fires only on the launch that
/// created the state is a note the person investigating a week later cannot
/// see, and this is written for exactly that reader. The cost is bounded by
/// the size of `BUILTIN_UPGRADES` — at most one line per shipped manifest, once
/// per launch of a desktop app that starts at login — and a healthy install
/// prints none at all.
///
/// It speaks about the **file**, not about the provider, and the sentence says
/// so: `id` is not checked, only `file`. A user who renamed the manifest or
/// dropped in their own under the same name has a working provider, and this
/// line saying that `codex.toml` is not there is still true of the file. The
/// alternative — "provider X is missing" — would need the loaded manifest set,
/// which does not exist yet at this point in startup, and would be the claim
/// that is actually wrong in both of those cases.
///
/// The `exists` check earns its place on the "already settled" call above
/// (where nothing has asked `seed::upgrade_builtin` anything this launch) —
/// it is what tells a genuinely missing file apart from one this function has
/// no other way to ask about. It is *not* standing in for
/// `seed::upgrade_builtin`'s own classification: `UpgradeAction::Absent`
/// means what `exists()` returning `false` means — no directory entry
/// *reachable through that path* — which deliberately sweeps a dangling
/// symlink in with the genuinely absent: following it fails either way, and
/// the seeded copy then replaces the dead link rather than standing on it.
/// Anything `read_regular_file` refuses instead is
/// `UpgradeAction::Unreadable`, said with its own line at the call site,
/// not this one.
fn decided_yet_absent(dir: &std::path::Path, upgrade: &seed::BuiltinUpgrade) -> Option<String> {
    if dir.join(upgrade.file).exists() {
        return None;
    }
    Some(absent_note(upgrade))
}

/// The sentence itself, without asking the filesystem anything.
///
/// Split from [`decided_yet_absent`] so a test can say what the log must *not*
/// contain. Asking that of `decided_yet_absent` is impossible by construction —
/// it answers `None` for the file that is there — so the negative half of the
/// test had drifted into asserting that `exists()` works, and a `diag::line`
/// hoisted out of its `if let` would have filled a healthy install's log with
/// "not in the plugins folder" on every launch with the test still green.
///
/// The advice names its side effect. "Reset plugins" writes every shipped
/// manifest unconditionally (`seed::reseed_defaults`), so telling someone to
/// press it to get one file back, without saying it overwrites the edits they
/// made to the others, is advice that costs them something.
fn absent_note(upgrade: &seed::BuiltinUpgrade) -> String {
    format!(
        "{} ({}) is not in the plugins folder and this install has already had its \
         say — not putting it back. \"Reset plugins\" restores every shipped \
         manifest, overwriting edits.",
        upgrade.file, upgrade.to_version
    )
}

/// Load every plugin manifest directly inside `dir`. An invalid manifest is
/// logged and skipped — one broken third-party `.toml` must never take the
/// whole app down. A manifest whose `id` duplicates an earlier one is
/// dropped too (see [`dedup_plugin_ids`]) — two manifests sharing one id
/// would otherwise share (and clobber) that id's single `PluginCache` slot.
///
/// Deliberately a **pure directory read** — it never seeds the built-in
/// Codex/Claude manifests. Seeding happens exactly once, in `main`, before
/// the very first call to this function; the only other place the built-ins
/// get (re)written is the explicit "Reset plugins" action
/// (`plugin::seed::reseed_defaults`). This matters because this function is
/// also what every reload path (`reload_manifests_only`, run on every
/// settings-sheet open) calls: if it seeded an empty directory, deleting the
/// last plugin manifest and reopening Settings would silently resurrect
/// codex/claude — which is exactly the bug this split fixes.
///
/// A plugin's enable state is **not** applied here: a disabled plugin still
/// belongs to the loaded set (so the manager can list and re-enable it), it
/// is merely skipped at fetch ([`spawn_plugin_fetch`]/[`sync_fetch_all`]) and
/// hidden from [`readings`] because its cache slot stays empty.
fn load_plugins_from(dir: &std::path::Path) -> Vec<PluginManifest> {
    let manifests: Vec<PluginManifest> = manifest::load_dir(dir)
        .into_iter()
        .filter_map(|result| match result {
            Ok(m) => Some(m),
            Err((path, msg)) => {
                diag::line(format!(
                    "skipping invalid plugin manifest {}: {msg}",
                    path.display()
                ));
                None
            }
        })
        .collect();
    let manifests = dedup_plugin_ids(manifests);
    // `manifest::load_dir` above already scanned `dir` once — this logs what
    // it found there rather than scanning it a second time (with its own
    // sort and name-join) purely to describe what the first scan was about
    // to do. `manifests.len()` is what survived parsing *and* the dedup just
    // above — the set the app will actually read — `dir.display()` is where
    // they came from; a broken `.toml` already logged its own line, above,
    // by id.
    diag::line(format!(
        "loaded {} plugin manifest(s) from {}",
        manifests.len(),
        dir.display()
    ));
    // A backstop, not the primary defence any more: `dedup_plugin_ids` above
    // already drops the later of any two manifests claiming one reading id,
    // so this should find nothing on the set it just returned. Left in
    // because it is cheap over an already-small list and it is the only
    // thing standing between `owning_manifest` and a silent collision should
    // some future caller ever hand it a `Vec<PluginManifest>` assembled some
    // other way.
    for id in colliding_reading_ids(&manifests) {
        diag::line(format!(
            "two plugin manifests both claim the reading id \"{id}\" (a plugin id and another \
             plugin's id-plus-surface can spell the same thing); neither will remember its quota \
             windows — no \"not started\" row and no auto-ping boundary — until one is renamed or \
             removed"
        ));
    }
    manifests
}

/// Reading ids more than one manifest claims, which [`owning_manifest`]
/// deliberately refuses to resolve. Pure so the rule is testable; the caller
/// logs, because a feature that switches itself off has to say so — the two
/// providers involved keep working in every other respect, so there is nothing
/// on screen to notice.
fn colliding_reading_ids(manifests: &[PluginManifest]) -> Vec<String> {
    let mut claims: BTreeMap<String, usize> = BTreeMap::new();
    for m in manifests {
        // Counted once per manifest: one manifest declaring two surfaces that
        // spell the same reading id is its own bug, not a collision between
        // plugins, and it must not report itself as one.
        let own: HashSet<String> = m
            .surface
            .iter()
            .map(|s| surface_reading_id(&m.id, &s.id))
            .collect();
        for id in own {
            *claims.entry(id).or_default() += 1;
        }
    }
    claims
        .into_iter()
        .filter(|(_, claimants)| *claimants > 1)
        .map(|(id, _)| id)
        .collect()
}

/// Drop every manifest after the first with a given `id`, **and** every
/// manifest after the first to claim a given reading id.
///
/// `manifests` is already sorted by `order`, ties by `id` (see
/// `plugin::manifest::load_dir`), so "first" here is well-defined and stable —
/// the lowest-`order` (then lowest-`id`) manifest always wins a duplicate.
/// Runs over every successfully-parsed manifest regardless of `enabled`, so a
/// disabled well-known manifest still shadows a stray third-party one
/// claiming the same id (or the same reading id). Split out from
/// [`load_plugins`] so the dedup rule itself is a pure, directly testable
/// function.
///
/// The reading-id half exists beside the plain-id one, not instead of it,
/// because two *different* plugin ids can still spell the same reading id:
/// [`surface_reading_id`] flattens a plugin id and a surface id into one
/// string, and a third-party plugin id'd `claude-cli` collides with plugin
/// `claude`'s `cli` surface the same way a duplicate id does. `owning_manifest`
/// already refuses to answer for a reading id two *loaded* manifests both
/// claim — this is what keeps that refusal from ever being reached in the
/// first place: without it, both manifests would still produce a
/// `ProviderReading` under the identical id, and `refresh_model` would key
/// both onto the same window-model cache slot (`reconcile_window_model`,
/// `reconcile_balance_model`), so one provider's card and hover state would
/// intermittently show the other's rows rather than draw a plainly-broken
/// screen. Losing the whole later manifest, the same as a duplicate plain id,
/// is what a screen behaving consistently for the survivor costs.
fn dedup_plugin_ids(manifests: Vec<PluginManifest>) -> Vec<PluginManifest> {
    // Joined once, up front, rather than cloning every id into its own
    // `Vec<String>` entry to `.join(", ")` again inside the closure below —
    // this can only ever be read from, at most once per duplicate found, so
    // one `String` built ahead of the loop is all either diagnostic line
    // needs.
    let ids = manifests
        .iter()
        .map(|m| m.id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut claimed_reading_ids: HashSet<String> = HashSet::new();
    manifests
        .into_iter()
        .filter(|m| {
            if !seen_ids.insert(m.id.clone()) {
                // The version and the whole loaded set, because the message
                // without them is unactionable: it says a duplicate arrived
                // and nothing about where from, and a folder holding one file
                // per id can still produce one if something loads twice.
                diag::line(format!(
                    "ignoring plugin manifest with duplicate id \"{}\" version \"{}\" (keeping the first one loaded); loaded set was [{ids}]",
                    m.id,
                    m.version,
                ));
                return false;
            }
            let own_reading_ids: Vec<String> = m
                .surface
                .iter()
                .map(|s| surface_reading_id(&m.id, &s.id))
                .collect();
            if let Some(collision) = own_reading_ids
                .iter()
                .find(|rid| claimed_reading_ids.contains(*rid))
            {
                diag::line(format!(
                    "ignoring plugin manifest \"{}\" version \"{}\": its reading id \"{collision}\" \
                     is already claimed by an earlier-loaded plugin (keeping the earlier one); \
                     loaded set was [{ids}]",
                    m.id,
                    m.version,
                ));
                return false;
            }
            claimed_reading_ids.extend(own_reading_ids);
            true
        })
        .collect()
}

fn plugin_by_id<'a>(plugins: &'a [PluginManifest], id: &str) -> Option<&'a PluginManifest> {
    plugins.iter().find(|m| m.id == id)
}

// ── Plugin manager actions: reload / add / edit / remove ──────────────────
//
// The manager (settings sheet) lets the user manage manifests as *files* on
// disk, not just config toggles: add one via a native file picker, open one
// in a text editor, remove one after a native confirm. None of that needs a
// new dependency. macOS reaches all three through `osascript` (AppleScript);
// Windows reaches them through the SDK the `windows` crate already binds for
// the Claude desktop token — `MessageBoxW` and `GetOpenFileNameW`. An
// `rfd`-style dialog crate was considered and rejected on that basis: it
// would add a dependency for a handful of one-liners that are already
// written, on both platforms.

/// Drop [`throttle`] state for every id whose manifest is not the same
/// before and after a reload — added, removed or edited, by whole-manifest
/// equality. `throttle::State::adopt`'s own invalidator only notices a
/// *credential* change; an id whose `[[http.request]] url` (or anything
/// else) changed under an unchanged token would otherwise go on being
/// served from, or paced against, the state the previous manifest built —
/// and one that disappeared entirely would sit in `throttle`'s process-wide
/// map for good. `old`/`new` are compared by id rather than position:
/// `load_plugins` sorts by `order` then `id` (see its own doc), which an
/// edit can itself change.
fn forget_changed_manifests(old: &[PluginManifest], new: &[PluginManifest]) {
    let old_by_id: HashMap<&str, &PluginManifest> =
        old.iter().map(|m| (m.id.as_str(), m)).collect();
    let new_by_id: HashMap<&str, &PluginManifest> =
        new.iter().map(|m| (m.id.as_str(), m)).collect();
    let mut ids: Vec<&str> = old_by_id.keys().chain(new_by_id.keys()).copied().collect();
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        if old_by_id.get(id) != new_by_id.get(id) {
            throttle::forget(id);
        }
    }
}

/// Reload every plugin manifest from disk (**no reseed** — that's what
/// `reset-plugins` is for; `load_plugins` is a pure read, see its own docs)
/// and rebuild the plugin-manager model. `load_plugins` only reads local TOML
/// files, so this never touches the network — safe to call on every
/// settings-sheet open (see the `settings-open` rising-edge check in the fast
/// timer) without adding a surprise network hit just for opening a sheet, and
/// safe to call after the last plugin manifest was deleted without
/// resurrecting the built-ins. Clearing `proj_cache` here, rather than at
/// each call site, is what keeps every reload/install/remove path covered
/// without depending on every future call site remembering to do it itself.
fn reload_manifests_only(
    plugins: &Plugins,
    plugin_model: &PluginRows,
    proj_cache: &ProjectionCache,
) {
    // `proj_cache` is `()` without the feature — there's nothing to clear,
    // but the parameter still has to be named to keep this signature
    // uniform for every call site.
    #[cfg(not(feature = "history"))]
    let _ = proj_cache;
    let previous = plugins.borrow().clone();
    *plugins.borrow_mut() = load_plugins();
    forget_changed_manifests(&previous, &plugins.borrow());
    refresh_plugins_model(plugin_model, &plugins.borrow());
    #[cfg(feature = "history")]
    proj_cache.borrow_mut().clear();
}

/// [`reload_manifests_only`] plus a fresh fetch of every (enabled) plugin —
/// used after add/remove, where the plugin set just changed and its rows
/// should show real data without waiting for the next scheduled tick, rather
/// than the cheaper manifests-only reload used merely for opening the
/// settings sheet.
fn reload_and_fetch(
    plugins: &Plugins,
    fetching: &Fetching,
    plugin_model: &PluginRows,
    tx: &mpsc::Sender<(String, u64, Vec<ProviderReading>)>,
    proj_cache: &ProjectionCache,
) {
    reload_manifests_only(plugins, plugin_model, proj_cache);
    // Clear in-flight markers so a fetch still running against the pre-reload
    // manifest set can't dedupe away the fresh one spawned below — mirrors
    // `reset-plugins`'s own comment on the same race.
    fetching.borrow_mut().clear();
    spawn_all_plugin_fetches(&plugins.borrow(), tx, fetching, Instant::now());
}

/// `add-plugin`'s intended write target for a newly-imported manifest's
/// `id`: `<dir>/<id>.toml`, but only if that path actually resolves *inside*
/// `dir` once both sides are canonicalized. Defence in depth alongside the
/// `id` charset check in `plugin::manifest::validate` (which already forbids
/// `/`, `..` and the like) — this check doesn't trust that validation alone;
/// it re-derives containment from the filesystem itself, so a future change
/// that constructs a `PluginManifest` some other way can't silently reopen
/// the path-traversal hole. Canonicalizing `dir` matters even for a
/// perfectly safe `id`: on macOS the OS config dir sits under a symlink
/// (`/var/folders/...` or `/tmp` → `/private/tmp`), so comparing raw paths
/// would reject every legitimate call. Fails closed: `None` if `dir` doesn't
/// exist yet, or if the resolved parent doesn't canonicalize to `dir` (either
/// because `id` tried to escape, or for any other reason canonicalization
/// can't complete) — callers must treat `None` as "refuse to write", never as
/// "fall back to something else".
fn plugin_manifest_target(dir: &std::path::Path, id: &str) -> Option<std::path::PathBuf> {
    let target = dir.join(format!("{id}.toml"));
    let dir_canon = dir.canonicalize().ok()?;
    let target_parent = target.parent()?;
    let target_parent_canon = target_parent.canonicalize().ok()?;
    if target_parent_canon != dir_canon {
        return None;
    }
    Some(target)
}

/// The on-disk path of a loaded plugin's manifest file. `load_dir` doesn't
/// retain an id → path mapping once manifests are merged into [`Plugins`]
/// (see its own docs), and re-deriving it here — only needed for the
/// occasional edit/remove click, never the hot fetch path — is simpler than
/// threading a path field through every manifest everywhere else: re-scan
/// `dir` and match each `*.toml`'s *parsed* `id`, which is authoritative
/// (unlike the filename, which is only a convention).
///
/// Deliberately **no blind `<id>.toml` fallback** when nothing in the
/// directory actually parses to this id right now: `remove-plugin` deletes
/// whatever path this returns, and a fallback-by-filename would risk
/// deleting the *wrong* file on an id collision, or (before the `id` charset
/// was validated — see `plugin::manifest::validate`) let a hostile `id`
/// resolve to a path outside `dir` entirely. `None` here means "don't touch
/// anything" for both callers (`edit-plugin` logs and gives up; `remove-plugin`
/// does the same) — safer than guessing. One accepted regression: a manifest
/// broken badly enough that it no longer parses can no longer be reopened via
/// `edit-plugin` to fix it by its conventional filename; the plugins folder
/// (`open-plugins-folder`) is still reachable for that case.
///
/// Two files can still parse to the same `id` — a stray copy dropped in by
/// hand, say — and `plugin::manifest::load_dir` already has a rule for
/// exactly that: lowest `order`, ties broken by path, the same key
/// `dedup_plugin_ids` uses to call every other claimant a duplicate and drop
/// it. Directory-listing order agrees with that by coincidence at best — it
/// is whatever the filesystem hands back, not even alphabetical on every one
/// this runs on — so every match is collected and sorted by that same key
/// rather than returning the first one the scan happens to meet. Anything
/// less would let Edit open, and Remove delete, a file the app never
/// actually loaded.
fn find_plugin_manifest_path(dir: &std::path::Path, id: &str) -> Option<std::path::PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut candidates: Vec<(i64, std::path::PathBuf)> = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        // Bounded and FIFO-safe: this scans every `*.toml` in the plugins
        // folder, so a name ending `.toml` is no guarantee of what is
        // actually behind it — the same reasoning `read_regular_file`'s own
        // doc gives for every other manifest read.
        if let Some(text) =
            tickover::plugin::read_regular_file(&path, tickover::plugin::SMALL_FILE_MAX_BYTES)
        {
            if let Ok(m) = PluginManifest::from_str(&text) {
                if m.id == id {
                    candidates.push((m.order, path));
                }
            }
        }
    }
    // `(order, path)`: every candidate here already shares `id`, so the
    // `id` term `load_dir`'s own key also sorts by can never break a tie —
    // this is that same key with the constant term dropped.
    candidates.sort();
    candidates.into_iter().next().map(|(_, path)| path)
}

/// Drop a removed plugin's provenance record from the registry lockfile at
/// `path` — the registry-state.json counterpart of
/// `config::remove_plugin_keys`'s cleanup-on-delete role for `config.json`.
/// Without this, reinstalling the same `id` by hand later would keep the
/// stale `origin_sha256` from the deleted install around, making
/// `registry::diff_installed`'s local-edits/overwrite-safe verdict for the
/// new install wrong (it would be diffed against bytes that no longer exist
/// on disk at all). No-op — never even opens the file for writing — when
/// there's no record for `id` (nothing to clean up) or no lockfile at all
/// yet (`RegistryLockState::get` on the default-empty state), so a plugin
/// that was never installed via the registry doesn't spuriously create an
/// empty `registry-state.json`. `path` is a parameter (rather than this
/// function calling `registry::lockfile_path()` itself) purely so it's
/// testable against a tempdir instead of the real lockfile — the caller
/// (`remove-plugin`) passes the real path.
fn remove_lockfile_entry(path: &std::path::Path, id: &str) {
    let mut lock = registry::load_lockfile(path);
    if lock.get(id).is_none() {
        return;
    }
    lock.remove(id);
    if let Err(e) = registry::save_lockfile(path, &lock) {
        diag::line(format!(
            "could not save registry lockfile {}: {e}",
            path.display()
        ));
    }
}

/// Keep a helper process's `Child` around long enough to be reaped by a
/// `try_wait()` on a later tick (see [`SpawnedHelpers`]'s own doc) instead of
/// dropping it — and with it, any chance of ever reaping it — the moment
/// `.spawn()` returns. A spawn that failed has nothing to keep; the error
/// itself goes unreported here, matching every call site's existing "best
/// effort" handling of the OS declining to run a file manager or an editor.
fn keep_alive(helpers: &SpawnedHelpers, spawned: std::io::Result<std::process::Child>) {
    if let Ok(child) = spawned {
        helpers.borrow_mut().push(child);
    }
}

/// Drop every entry in `helpers` whose process has already exited —
/// `try_wait()` both asks and, on `Ok(Some(_))`, reaps it, the same call
/// [`std::process::Child::wait`] makes, just non-blocking. A child still
/// running is kept for the next tick to ask again; one `try_wait` itself
/// fails on (a kernel-level error, not "still running") is dropped too —
/// there is nothing more this app can do about it, and holding onto a
/// `Child` it can no longer even poll would only grow the list forever.
fn reap_spawned_helpers(helpers: &SpawnedHelpers) {
    helpers
        .borrow_mut()
        .retain_mut(|child| match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(e) => {
                diag::line(format!(
                    "spawned helper process: could not poll its exit status, giving up on it: {e}"
                ));
                false
            }
        });
}

/// Reveal the plugin manifests directory in the OS file manager.
fn open_in_file_manager(dir: &std::path::Path, helpers: &SpawnedHelpers) {
    let _ = std::fs::create_dir_all(dir); // best effort, so there is something to open
    #[cfg(target_os = "macos")]
    {
        keep_alive(helpers, std::process::Command::new("open").arg(dir).spawn());
    }
    #[cfg(target_os = "windows")]
    {
        keep_alive(
            helpers,
            std::process::Command::new("explorer").arg(dir).spawn(),
        );
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        keep_alive(
            helpers,
            std::process::Command::new("xdg-open").arg(dir).spawn(),
        );
    }
}

/// Open one manifest file in the user's default *text* editor. `open -t`
/// (macOS) forces a text-editor handler even if `.toml` happens to be
/// associated with something else; the other platforms have no equivalent
/// flag, so they fall back to the same "open with whatever's registered"
/// launcher used for the folder above — good enough for a manifest that is,
/// after all, a plain-text file.
fn open_in_text_editor(path: &std::path::Path, helpers: &SpawnedHelpers) {
    #[cfg(target_os = "macos")]
    {
        keep_alive(
            helpers,
            std::process::Command::new("open")
                .arg("-t")
                .arg(path)
                .spawn(),
        );
    }
    #[cfg(target_os = "windows")]
    {
        keep_alive(
            helpers,
            std::process::Command::new("notepad").arg(path).spawn(),
        );
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        keep_alive(
            helpers,
            std::process::Command::new("xdg-open").arg(path).spawn(),
        );
    }
}

/// Escape a string for embedding inside an AppleScript double-quoted string
/// literal (`"` and `\` are the whole alphabet AppleScript string literals
/// care about). Defence-in-depth: `plugin::manifest::validate` already
/// restricts a plugin id to `[A-Za-z0-9_-]`, none of which needs escaping, but
/// this runs regardless — a validation rule loosened later, or a string built
/// from something other than an id, must never be able to break out of the
/// `display dialog`/`display alert` string it gets interpolated into.
#[cfg(any(target_os = "macos", test))]
fn applescript_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            // Backslash first, always: escaping the quote first would then
            // double every backslash this step just added.
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            // A raw newline cannot appear inside an AppleScript string
            // literal — the script becomes a syntax error, osascript exits
            // non-zero, and every dialog here reads that as "not approved".
            // Failing closed is right, but a manifest could then suppress its
            // own disclosure by putting a newline in the text, and the user
            // would see nothing at all rather than the thing they should be
            // deciding about. Escaped, it stays inside the literal and gets
            // shown.
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Anything else below space has no AppleScript escape and no
            // business in a dialog.
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Best-effort native "something went wrong" alert. A failure to put anything
/// on screen at all is swallowed — nothing here logs it. Every call site is
/// expected to call [`diag::line`] of its own alongside this, so a developer
/// (not the user) can still tell what happened even when the dialog itself
/// never made it to screen.
fn show_alert(title: &str, message: &str) {
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            r#"display alert "{}" message "{}""#,
            applescript_escape(title),
            applescript_escape(message)
        );
        let _ = std::process::Command::new("osascript")
            .arg("-e")
            .arg(&script)
            .output();
    }
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK};
        let _ = windows_message_box(title, message, MB_OK | MB_ICONWARNING);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (title, message);
    }
}

/// Native "are you sure?" gate for a destructive remove, run synchronously on
/// the calling (UI) thread. `remove-plugin` fires with no confirmation of its
/// own by design (see the callback's doc comment in `ui/app.slint`) — this is
/// the only thing standing between one click and a deleted manifest file.
/// Each platform's own dialog rather than a crate that draws one: a native
/// dialog is indistinguishable from a Slint-drawn one to the user, and both
/// platforms already ship what this needs (`osascript` here, `MessageBoxW`
/// there — see `windows_message_box`, `#[cfg(target_os = "windows")]` only,
/// so not a doc link from this un-gated function).
///
/// Any failure to get an answer at all (no display, a missing binary, an API
/// that returned nothing) is treated as "not confirmed", never as
/// "confirmed", so a broken environment fails safe — see [`confirm_parse`]
/// for the pure part of this.
fn confirm_remove_plugin(id: &str) -> bool {
    let prompt = format!("Remove plugin \"{id}\"? Its .toml file will be deleted.");
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            r#"display dialog "{}" buttons {{"Cancel","Remove"}} default button "Cancel" cancel button "Cancel" with icon caution"#,
            applescript_escape(&prompt)
        );
        match std::process::Command::new("osascript")
            .arg("-e")
            .arg(&script)
            .output()
        {
            Ok(out) if out.status.success() => confirm_parse(&String::from_utf8_lossy(&out.stdout)),
            _ => false, // Cancel, window closed, or osascript missing/failed
        }
    }
    #[cfg(target_os = "windows")]
    {
        // Yes/No rather than Cancel/Remove: a message box's buttons are the
        // ones Windows gives it, and the alternative — the abort/retry/ignore
        // set — names nothing a user would recognise as removing a plugin.
        // The prompt says what "Yes" does, which is what the button labels
        // were carrying on macOS.
        use windows::Win32::UI::WindowsAndMessaging::{
            IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
        };
        windows_message_box(
            "Remove plugin",
            &prompt,
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        ) == Some(IDYES)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = prompt;
        false
    }
}

/// Native confirmation for restoring the bundled manifest files. This must
/// stay ahead of the reset callback's first filesystem or cache operation:
/// unlike a refresh, reseeding deliberately replaces user edits.
///
/// The template list is the source of truth for both what the dialog names
/// and what [`seed::reseed_defaults`] can replace. Any unavailable dialog or
/// unexpected answer means "Cancel".
fn reset_plugins_prompt() -> String {
    let file_names = seed::DEFAULT_TEMPLATES
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Reset bundled plugins?\n\nThis replaces local edits to {file_names}. Missing bundled files will be restored. Third-party plugins and settings stay unchanged."
    )
}

fn reset_plugins_failure_alert(
    outcome: &seed::SeedOutcome,
) -> Option<(&'static str, &'static str)> {
    if outcome.failed.is_empty() {
        return None;
    }
    if outcome.written.is_empty() {
        Some((
            "Could not reset plugins",
            "No bundled manifests were changed. See the diagnostics log for details.",
        ))
    } else {
        Some((
            "Some plugins were not reset",
            "Some bundled manifests could not be restored. See the diagnostics log for details.",
        ))
    }
}

fn confirm_reset_plugins() -> bool {
    let prompt = reset_plugins_prompt();
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            r#"display dialog "{}" buttons {{"Cancel","Reset"}} default button "Cancel" cancel button "Cancel" with icon caution"#,
            applescript_escape(&prompt)
        );
        reset_plugins_confirmed(run_osascript_dialog(&script).as_deref())
    }
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::UI::WindowsAndMessaging::{
            IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
        };
        windows_message_box(
            "Reset bundled plugins",
            &prompt,
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        ) == Some(IDYES)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = prompt;
        false
    }
}

/// The pure fail-closed part of the reset dialog. A native dialog may report
/// any label or no answer at all; only the literal destructive label opens
/// the reset path.
#[cfg(any(target_os = "macos", test))]
fn reset_plugins_confirmed(button: Option<&str>) -> bool {
    button == Some("Reset")
}

/// One native message box, returning the clicked button's `ID*` constant —
/// `None` when the box could not be shown at all, which every caller reads
/// the same way it reads a Cancel.
///
/// `MB_TOPMOST` because the popover this is raised over sets its own window
/// level to always-on-top (see [`present_popover`]); without it the dialog
/// can open *behind* the card that prompted it, leaving a UI thread blocked
/// on a window the user cannot see. `MB_SETFOREGROUND` for the same reason
/// one level up — the app may not be the foreground process when a fetch
/// result lands and asks for approval.
#[cfg(target_os = "windows")]
fn windows_message_box(
    title: &str,
    message: &str,
    style: windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_STYLE,
) -> Option<windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_RESULT> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_SETFOREGROUND, MB_TOPMOST, MESSAGEBOX_RESULT,
    };

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let (text, caption) = (wide(message), wide(title));
    let result = unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            style | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    // Zero is the documented "could not create the dialog" answer (out of
    // memory, or no window station to put it on). It is not a button, so it
    // must not be compared against one.
    (result != MESSAGEBOX_RESULT(0)).then_some(result)
}

/// Pure parse of `display dialog`'s stdout when a button was clicked
/// ("button returned:Remove" on success, part of a comma-joined AppleEvent
/// record that may carry other fields too — e.g. "button returned:Remove,
/// gave up:false" when a timeout parameter is present). `contains`, not an
/// exact match, so this survives that record growing a field this build
/// doesn't otherwise use; it still can never match the Cancel button's own
/// text, so an unrecognized or unexpected format stays "not confirmed" —
/// never accidentally authorizing a delete.
#[cfg(any(target_os = "macos", test))]
fn confirm_parse(stdout: &str) -> bool {
    stdout.contains("button returned:Remove")
}

/// Native "choose a `.toml` file" dialog, returning the picked path.
/// `None` on Cancel, a closed window, or the dialog failing to open at all —
/// the same fail-safe stance as [`confirm_remove_plugin`] (never invents a
/// path to import).
fn pick_toml_file() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"POSIX path of (choose file with prompt "Choose a plugin .toml file" of type {"toml"})"#;
        let out = std::process::Command::new("osascript")
            .arg("-e")
            .arg(script)
            .output()
            .ok()?;
        if !out.status.success() {
            return None; // user cancelled, or osascript itself failed
        }
        parse_picked_path(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(target_os = "windows")]
    {
        windows_pick_toml_file()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// The common-dialog file picker, filtered to `.toml`.
///
/// `OFN_NOCHANGEDIR` is not optional: without it the dialog leaves the
/// *process* sitting in whatever directory the user browsed to, and every
/// relative path this app resolves afterwards would follow it there.
/// `OFN_FILEMUSTEXIST` keeps a typed-in name that names nothing from coming
/// back as a path to import.
#[cfg(target_os = "windows")]
fn windows_pick_toml_file() -> Option<std::path::PathBuf> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    // A filter is a run of null-separated label/pattern pairs closed by a
    // second null — not a string with separators in it, so it is spelled out
    // as UTF-16 with the nulls in place rather than built with `wide()`.
    let filter: Vec<u16> = "Plugin manifest (*.toml)\0*.toml\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Choose a plugin .toml file\0".encode_utf16().collect();
    // The buffer is the only place the answer can land, and a path can be up
    // to 32767 UTF-16 units. Sized for that rather than MAX_PATH, so a file
    // under a deep path is pickable instead of silently truncated.
    let mut file = vec![0u16; 32768];

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file.as_mut_ptr()),
        nMaxFile: file.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    // FALSE is both "cancelled" and "failed to open"; neither is a path.
    if !unsafe { GetOpenFileNameW(&mut ofn) }.as_bool() {
        return None;
    }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    parse_picked_path(&String::from_utf16_lossy(&file[..len]))
}

/// Pure parse of a file picker's raw output — the Windows dialog's buffer, or
/// `choose file`'s stdout on macOS (the raw POSIX path, trailing newline) —
/// as a path, or `None` when there is nothing usable in it. One rule for
/// both: never trust external output blindly, so empty output (shouldn't
/// happen on a successful pick, but might) yields `None` rather than an
/// empty path. Split out so that rule is testable without a dialog on screen.
#[cfg(any(target_os = "windows", target_os = "macos", test))]
fn parse_picked_path(raw: &str) -> Option<std::path::PathBuf> {
    // Only the line ending is stripped, not whitespace: a filename ending in
    // a space is legal on APFS (and the picker can hand back exactly that),
    // so `trim()` would silently break a real path. The all-whitespace case
    // is still empty output — checked with a full `trim` rather than
    // mistaken for a path of spaces.
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(trimmed))
    }
}

// ── Plugin state (generic over id) ───────────────────────────────────────

/// Whether a plugin is currently enabled — its config override if the user
/// set one, else the manifest's own `enabled` (precedence config > manifest).
/// The well-known-id bridge for the legacy config keys lives entirely in
/// [`config`]; nothing here hard-codes a plugin id.
fn plugin_enabled(m: &PluginManifest) -> bool {
    config::plugin_enabled(&m.id, m.enabled)
}

// ── Active surfaces ──────────────────────────────────────────────────────

/// Which of a plugin's surfaces are active right now: every non-opt-in
/// surface always, an opt-in one only when the user has enabled it (per
/// plugin/surface, via [`config::plugin_surface_enabled`] — which bridges the
/// legacy `monitor_desktop` key for Claude's desktop surface). Manifest
/// surface order is preserved.
fn active_surface_ids(m: &PluginManifest) -> Vec<String> {
    m.surface
        .iter()
        .filter(|s| !s.opt_in || config::plugin_surface_enabled(&m.id, &s.id))
        .map(|s| s.id.clone())
        .collect()
}

// ── Plugin options ────────────────────────────────────────────────────────

/// Every `[[option]]` a plugin declares, resolved to its current value
/// ([`config::plugin_option`]: config override if the user set one, else the
/// manifest's own `default`). `BTreeMap` for the deterministic iteration
/// order [`tickover::plugin::substitute_options`] relies on. Read once per fetch
/// (mirrors [`active_surface_ids`]) and passed straight into
/// [`scheduler::fetch`] — the engines never read config themselves (see their
/// module docs).
fn plugin_options(m: &PluginManifest) -> BTreeMap<String, bool> {
    m.option
        .iter()
        .map(|opt| {
            (
                opt.key.clone(),
                config::plugin_option(&m.id, &opt.key, opt.default),
            )
        })
        .collect()
}

// ── Fetch scheduling ─────────────────────────────────────────────────────

/// Drain every engine/auth module's own diagnostic queue and hand each line
/// to [`diag::line`] — the one place any of them can actually reach it, since
/// none of `auth`, `engine_http`, `engine_logfile` or `plugin::time` can call
/// into this binary crate's `diag` directly (see `auth::PENDING_DIAGNOSTICS`'s
/// own doc for why). Called right after a fetch that might have filled any of
/// them, rather than on a timer: a queue not drained this pass is drained the
/// next one, so nothing waits longer than one `refresh_secs` tick to actually
/// reach the log.
fn drain_engine_diagnostics() {
    for line in auth::take_pending_diagnostics() {
        diag::line(line);
    }
    for line in engine_http::take_pending_diagnostics() {
        diag::line(line);
    }
    for line in engine_logfile::take_pending_diagnostics() {
        diag::line(line);
    }
    for line in plugin_time::take_pending_diagnostics() {
        diag::line(line);
    }
}

/// Kick off a background fetch for one plugin, unless it is disabled, or a
/// fetch is already in flight for it (dedup by plugin id, so any number of
/// plugins can be tracked with one `fetching` map). `active_surface_ids`/
/// `options` are resolved by the caller, before this function decides
/// whether a fetch actually happens — not inside the background thread, so
/// a config change mid-flight can't retroactively alter an already-
/// dispatched fetch.
///
/// `now` is a parameter rather than read here with `Instant::now()`, the
/// same reason [`ping_probe_decision`] takes one: a test that wants to prove
/// the stalled-fetch path needs an `InFlight` already older than
/// [`FETCH_PATIENCE`], and the only way to build that without ever
/// subtracting from `Instant::now()` — which panics if the result would
/// precede the monotonic clock's own epoch — is to hand this function a
/// `now` computed by *adding* to the `started` it recorded.
fn spawn_plugin_fetch(
    m: &PluginManifest,
    active_surface_ids: Vec<String>,
    options: BTreeMap<String, bool>,
    tx: &mpsc::Sender<(String, u64, Vec<ProviderReading>)>,
    fetching: &Fetching,
    now: Instant,
) {
    if !plugin_enabled(m) {
        return; // disabled plugins are never fetched
    }
    // Only spent on the `Admission::Start` arm below — `Wait`/`Stalled` both
    // `return` before a generation would ever be read back out of `fetching`,
    // so drawing one for them only to throw it away unused would move
    // `NEXT_FETCH_GENERATION` for nothing.
    let generation;
    {
        let mut in_flight = fetching.borrow_mut();
        let existing = in_flight.get(&m.id).copied();
        let elapsed = existing.map(|f| now.saturating_duration_since(f.started));
        match admit_fetch(elapsed, FETCH_PATIENCE) {
            Admission::Wait => return,
            // Never a second thread walking this plugin's own fetch
            // while the first one still is — logged once per stall (not
            // once per tick) by marking the existing entry rather than
            // replacing it, and otherwise treated exactly like `Wait`: no
            // insert, no spawn, below.
            Admission::Stalled => {
                if let Some(f) = existing {
                    if !f.stall_logged {
                        diag::line(format!(
                            "plugin \"{}\": fetch still running after {}s, not starting another",
                            m.id,
                            FETCH_PATIENCE.as_secs()
                        ));
                        in_flight.insert(
                            m.id.clone(),
                            InFlight {
                                stall_logged: true,
                                ..f
                            },
                        );
                    }
                }
                return;
            }
            Admission::Start => {}
        }
        generation = next_fetch_generation();
        in_flight.insert(
            m.id.clone(),
            InFlight {
                generation,
                started: now,
                stall_logged: false,
            },
        );
    }
    let manifest = m.clone();
    let tx = tx.clone();
    // `Builder::spawn` rather than `thread::spawn`: the latter panics when the
    // OS won't give out a thread, and the panic would land here — after the
    // in-flight flag went up and before anything exists to take it down again,
    // leaving this plugin marked as fetching for good.
    let spawned = std::thread::Builder::new().spawn(move || {
        // The in-flight flag is cleared by the receiver, on the strength of a
        // message arriving — so this thread has to send one however it ends.
        // A panic anywhere in a fetch (a provider's response is JSON from the
        // network, parsed by manifest-driven code) would otherwise leave this
        // plugin marked as fetching for the life of the process, and it would
        // never be polled again.
        let guard = FetchGuard {
            id: manifest.id.clone(),
            generation,
            tx: Some(tx),
        };
        let readings = scheduler::fetch(&manifest, &active_surface_ids, &options);
        drain_engine_diagnostics();
        guard.finish(readings);
    });
    if spawned.is_err() {
        // No thread, so no result will ever arrive to clear the flag. Only
        // ours: a later fetch that replaced this entry must keep its place.
        let mut in_flight = fetching.borrow_mut();
        if in_flight
            .get(&m.id)
            .is_some_and(|f| f.generation == generation)
        {
            in_flight.remove(&m.id);
        }
    }
}

/// Sends a fetch's result exactly once — on [`FetchGuard::finish`], or, if the
/// fetch never got that far (a panic unwinding through it), an empty one on
/// drop. The receiver reads that as "this plugin has nothing right now": its
/// rows go quiet until the next fetch restores them, which is a great deal
/// better than the plugin staying marked in-flight and never being polled
/// again.
///
/// "Unwinding through it" is the load-bearing word. This crate's release
/// profile does not set `panic = "abort"` (see `Cargo.toml` for why), so a
/// panic on this fetch thread unwinds the same way it does in a debug or
/// test build — running `drop` before the thread ends — in the shipped
/// binary too, not only under `cargo test`.
struct FetchGuard {
    id: String,
    /// Which fetch this is, so a result that arrives after the app stopped
    /// waiting for it is recognised as stale rather than applied.
    generation: u64,
    /// Taken by whichever of [`FetchGuard::finish`] and `drop` runs first, so
    /// the result is sent exactly once and the guard still drops normally.
    tx: Option<mpsc::Sender<(String, u64, Vec<ProviderReading>)>>,
}

impl FetchGuard {
    fn finish(mut self, readings: Vec<ProviderReading>) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send((self.id.clone(), self.generation, readings));
        }
    }
}

impl Drop for FetchGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            if std::thread::panicking() {
                diag::line(format!(
                    "{}: fetch panicked, sending an empty result",
                    self.id
                ));
            }
            let _ = tx.send((self.id.clone(), self.generation, Vec::new()));
        }
    }
}

/// Kick off a background fetch for every plugin (dedup still applies per
/// plugin) — used on startup, a tray-icon click and the "Refresh now" menu
/// item.
fn spawn_all_plugin_fetches(
    plugins: &[PluginManifest],
    tx: &mpsc::Sender<(String, u64, Vec<ProviderReading>)>,
    fetching: &Fetching,
    now: Instant,
) {
    for m in plugins {
        spawn_plugin_fetch(
            m,
            active_surface_ids(m),
            plugin_options(m),
            tx,
            fetching,
            now,
        );
    }
}

/// Fetch every enabled plugin synchronously, blocking the calling thread —
/// used only by the screenshot snapshot modes, which need data present before
/// the first render. Disabled plugins are skipped, matching the async path.
fn sync_fetch_all(plugins: &[PluginManifest]) -> HashMap<String, Vec<ProviderReading>> {
    plugins
        .iter()
        .filter(|m| plugin_enabled(m))
        .map(|m| {
            let readings = scheduler::fetch(m, &active_surface_ids(m), &plugin_options(m));
            // Same drain as `spawn_plugin_fetch`'s background thread — this
            // is the other of the two places `scheduler::fetch` runs from.
            drain_engine_diagnostics();
            (m.id.clone(), readings)
        })
        .collect()
}

/// Current Unix time in seconds (0 if the clock is before the epoch).
fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── Provider readings (universal model) ─────────────────────────────────────
//
// [`surface_reading_id`] (imported from `tickover::plugin`, the one
// definition `engine_http` also forwards to) is the reading id a given
// surface of a plugin appears under: the synthesized "default" surface
// reads under the plugin id verbatim, any other surface under
// "{plugin_id}-{surface_id}" — used throughout this section to always match
// a real reading id in the merged list.

/// Whether a reading id belongs to an active surface. A plain reading id must
/// itself be active (`"claude-desktop"` stays gated by the desktop surface's
/// opt-in). A dynamic *sub-account* row — a log-file engine can emit several
/// accounts under one surface, id'd `"<surface id>#<account>"` (e.g.
/// `"codex#plus"`) — is active whenever its surface base is: the `#` suffix
/// distinguishes accounts for the per-row window model without being a surface
/// of its own. Existing ids carry no `#`, so their routing is unchanged.
fn surface_id_active(reading_id: &str, active_ids: &HashSet<String>) -> bool {
    let base = reading_id
        .split_once('#')
        .map_or(reading_id, |(base, _)| base);
    active_ids.contains(base)
}

/// The reading id of a plugin's first declared surface — "the plugin's
/// primary account" for the auto-ping (Claude's CLI surface, never its
/// desktop one; Codex's single synthesized "default" surface).
fn first_surface_reading_id(m: &PluginManifest) -> Option<String> {
    let s = m.surface.first()?;
    Some(surface_reading_id(&m.id, &s.id))
}

/// The manifest a reading came from — [`surface_reading_id`] run backwards,
/// with the same `#` sub-account rule [`surface_id_active`] uses.
///
/// One function, because two independent inverses of the same naming scheme is
/// how this project has already shipped a rule that was alive in one engine and
/// dead in the other. Both callers that need to get from a reading back to what
/// its manifest *declares* — the seen-window registry and the panel's window
/// rows — come through here, and a test pins it to the ids [`readings_with`]
/// actually produces rather than to the scheme as written twice.
///
/// **Two manifests claiming one reading id means no answer, not the first
/// one.** The forward map flattens a plugin id and a surface id into a single
/// string, and that is not reversible in general: a third-party plugin whose
/// *id* is `claude-cli` produces the same reading id as plugin `claude`'s `cli`
/// surface. Picking either would file one provider's remembered windows under
/// the other's plugin — where `config::remove_plugin_keys` would not find them
/// on uninstall, and where the panel would draw one provider's declared windows
/// on the other's card.
///
/// Answering nothing is the safe half of a real cost, not a free one: **both**
/// providers would lose their remembered boundary, so the innocent one would
/// lose its hysteresis row *and* its auto-ping (which needs that boundary once
/// the window stops being reported). In practice that cost is no longer paid:
/// [`dedup_plugin_ids`] refuses the *later* of any two manifests claiming one
/// reading id before either ever reaches a live `plugins` list, logging which
/// one lost — this refusal is the backstop for a `plugins` slice assembled
/// some other way (a future caller, a test) rather than the everyday path.
fn owning_manifest<'a>(
    plugins: &'a [PluginManifest],
    reading_id: &str,
) -> Option<&'a PluginManifest> {
    let base = reading_id
        .split_once('#')
        .map_or(reading_id, |(base, _)| base);
    let mut claimants = plugins.iter().filter(|m| {
        m.surface
            .iter()
            .any(|s| surface_reading_id(&m.id, &s.id) == base)
    });
    let only = claimants.next()?;
    claimants.next().is_none().then_some(only)
}

/// Whether the reading's provider gets the "quota only" badge — true when
/// its manifest declares no `[history]` section. Always false without the
/// feature: that build has no Activity card for the badge to refer to.
#[cfg(feature = "history")]
fn quota_only_badge(plugins: &[PluginManifest], reading_id: &str) -> bool {
    owning_manifest(plugins, reading_id)
        .map(|m| m.history.is_none())
        .unwrap_or(false)
}
#[cfg(not(feature = "history"))]
fn quota_only_badge(_: &[PluginManifest], _: &str) -> bool {
    false
}

/// All provider readings, merged from each plugin's cached fetch result, in
/// plugin-manifest order (`plugins` is already sorted by `order`, ties by
/// `id` — see `plugin::manifest::load_dir`). This is the single source for
/// the popup list, the menu-bar pill and the compact tray title. Delegates to
/// [`readings_with`] (production `active_surface_ids` resolver) — see there
/// for the transforms applied.
fn readings(
    plugins: &[PluginManifest],
    cache: &HashMap<String, Vec<ProviderReading>>,
) -> Vec<ProviderReading> {
    readings_with(plugins, cache, active_surface_ids, plugin_enabled)
}

/// [`readings`]'s pure core. Both `active_surface_ids` and `enabled` are
/// injected — production passes the real [`active_surface_ids`] (which reads
/// the per-surface opt-in state from `config`) and [`plugin_enabled`]; tests
/// pass resolvers pinned to fixed values, so this stays unit-testable without
/// touching the real on-disk config.
///
/// Four transforms happen here, never inside an engine (`engine_logfile`'s
/// and `engine_http`'s own tests assert they always leave `bare_when_sole`
/// false):
///   * a disabled plugin contributes no reading. Its `PluginCache` slot is
///     already emptied on disable, so this is defense-in-depth — but making
///     it explicit closes any window where a fetch in flight at disable time
///     lands in the cache before the slot is cleared, and future code paths
///     that populate the cache differently.
///   * a reading whose surface is not *currently* active — an opt-in surface
///     the user has since toggled off (e.g. "Include Claude desktop
///     account") — is dropped entirely, even if it is still sitting in the
///     cache. A plugin's `PluginCache` slot holds a whole `engine::fetch`
///     result (every surface fetched *at fetch time*), so without this check
///     a stale desktop reading would keep showing until the next successful
///     fetch overwrites the slot (up to `refresh_secs` later), and a fetch
///     that was already in flight when the surface was toggled off would
///     still land in the cache and reappear once it completes. Comparing
///     against the active set at read time — not fetch time — closes both
///     gaps.
///   * a reading whose auth chain came back entirely absent
///     (`error == "no credentials found"` — every step of
///     `plugin::auth::resolve_token`'s chain was Absent) is dropped
///     entirely — an absent surface shows no row at all, rather than an error
///     line for a surface the user has simply never signed in to. Any other
///     error is kept and shown inline, unchanged.
///   * `bare_when_sole` is set true for every reading belonging to the
///     smallest-`order` plugin that actually produced a *visible* reading
///     (plugins are pre-sorted by order, so the first contributor wins),
///     false for every other plugin's — a bare "96/80" tray title reads as
///     that provider by convention. Tracking the first *visible* plugin (not
///     the first *loaded* one) means disabling the lowest-order provider
///     promotes the next visible one to bare, rather than leaving a bare
///     title pinned to a hidden plugin.
fn readings_with(
    plugins: &[PluginManifest],
    cache: &HashMap<String, Vec<ProviderReading>>,
    active_surface_ids: impl Fn(&PluginManifest) -> Vec<String>,
    enabled: impl Fn(&PluginManifest) -> bool,
) -> Vec<ProviderReading> {
    let mut out: Vec<ProviderReading> = Vec::new();
    // The owning plugin id for each pushed reading, parallel to `out` — used
    // below to pick the "bare" plugin (the first visible one).
    let mut owners: Vec<&str> = Vec::new();
    for m in plugins {
        if !enabled(m) {
            continue; // disabled plugins never contribute a reading
        }
        let Some(cached) = cache.get(&m.id) else {
            continue;
        };
        let active_ids: HashSet<String> = active_surface_ids(m)
            .iter()
            .map(|sid| surface_reading_id(&m.id, sid))
            .collect();
        for r in cached {
            if !surface_id_active(&r.id, &active_ids) {
                continue;
            }
            if r.error.as_deref() == Some(tickover::plugin::auth::NO_CREDENTIALS) {
                continue;
            }
            out.push(r.clone());
            owners.push(m.id.as_str());
        }
    }
    // The bare slot belongs to the first plugin with a window that can
    // actually print in the title, not merely the first with a reading or
    // with any window at all. What the flag licenses is printing this
    // provider's numbers without its label — and the numbers in that title
    // are `Primary`/`Secondary` window percentages only (`menu_bar_title`'s
    // own `chunk_pair` reads through `primary_window`/`secondary_window`,
    // both role-filtered). A provider that reports only balances (Copilot's
    // premium allowance) or only an `Extra`-role window (Grok's
    // billing-period credit usage — a real window, just not a subscription
    // one) contributes no title numbers either way, so handing it the slot
    // would leave the lone remaining provider printing `Cl 94/23` where it
    // used to print `94/23`, and such an account alone would print the bare
    // word `Tickover`.
    let bare_plugin_id = owners
        .iter()
        .zip(out.iter())
        .find(|(_, r)| {
            // Every half of this is load-bearing. `in_menu_bar`: an opt-in
            // surface the user keeps hidden (Claude's `desktop`) is not in
            // the title at all, so it must not claim the bare slot either —
            // otherwise it eats the slot and the one provider that *is*
            // printed keeps its label. `used_percent`: the title draws
            // numbers, and a window that arrived without one draws nothing
            // for this provider to be the bare spelling of.
            r.in_menu_bar
                && r.windows
                    .iter()
                    .any(|w| w.role != Role::Extra && w.used_percent.is_some())
        })
        .map(|(owner, _)| *owner);
    for (r, owner) in out.iter_mut().zip(owners.iter()) {
        r.bare_when_sole = Some(*owner) == bare_plugin_id;
    }
    out
}

/// Forget what one surface last read, leaving its plugin's other surfaces
/// alone.
///
/// Split out of the toggle handler because the id it has to match is composed
/// (`surface_reading_id`: `"<plugin>-<surface>"`, or bare `"<plugin>"` for a
/// lone `"default"` surface), and matching it by hand at the call site is the
/// kind of detail that goes wrong silently — it would simply clear nothing.
fn drop_surface_reading(cache: &PluginCache, plugin_id: &str, surface_id: &str) {
    let base = surface_reading_id(plugin_id, surface_id);
    // Built once, not once per element `retain` below visits: a plugin can
    // report several accounts under one surface.
    let sub_account_prefix = format!("{base}#");
    if let Some(readings) = cache.borrow_mut().get_mut(plugin_id) {
        // `surface_id_active`'s rule, applied to one surface: the id itself,
        // plus the `"<id>#<account>"` sub-account rows a log-file engine can
        // emit under it. Dropping only the exact id would leave those behind.
        readings.retain(|r| r.id != base && !r.id.starts_with(&sub_account_prefix));
    }
}

/// The readings whose row was on screen a moment ago and is not now.
///
/// A row that vanishes is the one panel state with no explanation anywhere. It
/// is *correct* to hide it — a provider whose credential store is not on this
/// machine is one the user does not have, and five shipped manifests would
/// otherwise fill the panel with rows about tools they never installed — but
/// "correct" and "silent" together are how the last two of these went
/// unexplained for a day each (the built-in that was never delivered, the
/// marker with no file). So the disappearance is stated where the other two
/// now are: in the log, at the moment it happens.
///
/// The predicate is "was drawn, is hidden now", not "had a working token": a
/// row showing `HTTP 500` is still a row, and its disappearance is exactly as
/// unexplained as a healthy one's. Only [`auth::NO_CREDENTIALS`] hides a row —
/// `readings()` filters on that one string — so only it can be the new state
/// here.
///
/// What that buys is silence where it matters. A provider nobody signed into
/// never had a drawn row to lose: its first poll has nothing cached to compare
/// against, and every poll after that compares hidden with hidden. So
/// installing this app with one CLI signed in writes one line about that CLI
/// and none about the other four, and a credential that goes away stays one
/// line rather than one a minute. A credential that
/// *flaps* speaks once per disappearance — the honest count, rather than a
/// promise of one that a latch would have to keep.
///
/// This is not the expired-token case, in either of its two shapes. A token
/// that is present and no longer accepted comes back 401, which keeps the
/// row and writes `engine_http::UNAUTHORIZED` on it; a token whose own
/// declared expiry has already passed, with no ping able to renew it, keeps
/// the row too and writes `engine_http::LAPSED` instead — the user still has
/// a credential, just a stale one. This is the credential being **gone**.
fn credentials_just_lost<'a>(
    previous: &[ProviderReading],
    now: &'a [ProviderReading],
) -> Vec<&'a ProviderReading> {
    let lost = |r: &ProviderReading| r.error.as_deref() == Some(auth::NO_CREDENTIALS);
    now.iter()
        .filter(|r| lost(r))
        .filter(|r| previous.iter().any(|p| p.id == r.id && !lost(p)))
        .collect()
}

/// A reading's Primary (5-hour) window, by reading id.
///
/// Test-only since the auto-ping started carrying its own `PingWindow`: the
/// tests still need "the window this reading calls Primary" in one line, and
/// compiling it into the binary would ship a function nothing calls.
#[cfg(test)]
fn primary_window_of<'a>(readings: &'a [ProviderReading], id: &str) -> Option<&'a Window> {
    readings.iter().find(|r| r.id == id)?.primary_window()
}

/// What the auto-ping needs to know about a plugin's 5-hour window — whether
/// or not the provider is currently reporting one.
struct PingWindow {
    used_percent: Option<f64>,
    resets_at: Option<u64>,
    period_minutes: Option<u64>,
}

/// The 5-hour window the auto-ping is about, or `None` when there is nothing
/// to ping for.
///
/// This exists because the two states the ping has to tell apart used to be
/// distinguishable by accident. "We could not read the provider" arrived as a
/// reading with no windows at all; "the provider reports no 5-hour window
/// because it is empty" arrived as a window with every field `None`. The
/// difference between them was that the second one was *emitted*, and the
/// presence rule removes that signal — a window nothing resolved for is
/// never emitted, so both look like an absent Primary slot.
///
/// So the question is asked of the manifest instead, which is where it always
/// belonged: the manifest is what knows the window exists. An errored reading
/// stops the ping (a provider we cannot read says nothing about its quota, and
/// pinging on that guess spends the user's own allowance); a clean reading with
/// no Primary row is the empty window this feature exists for.
///
/// `remembered_period_minutes` is the length the registry last heard stated
/// for this window (`config::SeenWindow::period_minutes`) — the caller's own
/// record, not this reading's. It is the only source left once the window has
/// gone quiet: a `from_field` primary window (Codex) states its length in the
/// very response that stops arriving, so the manifest has none to declare and
/// `ASSUMED_WINDOW_SECS` would otherwise stand in for it regardless of how
/// long the window actually runs.
fn ping_window(
    m: &PluginManifest,
    reading: Option<&ProviderReading>,
    remembered_period_minutes: Option<u64>,
) -> Option<PingWindow> {
    let reading = reading?;
    if reading.error.is_some() {
        return None;
    }
    let declared = m
        .windows
        .iter()
        .find(|w| w.role == manifest::Role::Primary)?;
    Some(match reading.primary_window() {
        Some(w) => PingWindow {
            used_percent: w.used_percent,
            resets_at: w.resets_at,
            period_minutes: w.period_minutes,
        },
        // Nothing reported. The length has to come from somewhere else.
        // `from_field` declares none of its own (Codex's period is read out
        // of the response) — `remembered_period_minutes` is what stands in
        // for it now; `ping_due`'s `ASSUMED_WINDOW_SECS` remains the fallback
        // for a window that has never yet been seen at all. `from_bounds`
        // does declare one, its own `assumed` fallback, which wins over the
        // registry's memory when both exist — a manifest-stated number for a
        // window the account has never yet reported a value for beats a
        // remembered one from before this reading went quiet.
        None => PingWindow {
            used_percent: None,
            resets_at: None,
            period_minutes: match declared.period.mode {
                manifest::PeriodMode::Assumed => declared.period.assumed,
                manifest::PeriodMode::FromField => remembered_period_minutes,
                manifest::PeriodMode::FromBounds => {
                    declared.period.assumed.or(remembered_period_minutes)
                }
            },
        },
    })
}

/// [`ping_window`] for a window named by its `[[windows]] id` — the one a
/// `[[window_ping]]` starts — rather than for whichever window is primary.
/// The same shape of answer: what the reading says about that window, or,
/// when it says nothing, a length to project the boundary with. `None` for an
/// errored reading, no reading, or an `id` the manifest does not declare
/// (`validate` refuses that last one at load).
fn named_ping_window(
    m: &PluginManifest,
    reading: Option<&ProviderReading>,
    window_id: &str,
    remembered_period_minutes: Option<u64>,
) -> Option<PingWindow> {
    let reading = reading?;
    if reading.error.is_some() {
        return None;
    }
    let (index, declared) = m
        .windows
        .iter()
        .enumerate()
        .find(|(_, w)| !w.id.is_empty() && w.id == window_id)?;
    let key = tickover::plugin::window_key(declared, index);
    let window = match reading.windows.iter().find(|w| w.key == key) {
        Some(w) => PingWindow {
            used_percent: w.used_percent,
            resets_at: w.resets_at,
            period_minutes: w.period_minutes,
        },
        None => PingWindow {
            used_percent: None,
            resets_at: None,
            period_minutes: match declared.period.mode {
                manifest::PeriodMode::Assumed => declared.period.assumed,
                manifest::PeriodMode::FromField => remembered_period_minutes,
                manifest::PeriodMode::FromBounds => {
                    declared.period.assumed.or(remembered_period_minutes)
                }
            },
        },
    };
    Some(window)
}

/// Run every `[[window_ping]]` of `m` whose window is due — each judged by
/// [`ping_due`] against its own record (`config::plugin_window_pinged_at`),
/// so starting one window neither spends nor delays another's ping. The
/// caller has already checked the plugin is enabled and its ping toggle on.
///
/// Read from the first surface, as `[ping]`'s primary window is: that is the
/// surface the seen-window registry's ping fallback is written for, and the
/// only one a CLI started without any account selection can be assumed to
/// speak for.
fn run_window_pings(
    m: &PluginManifest,
    first_id: &str,
    current: &[ProviderReading],
    written: &HashMap<(String, String, String), config::SeenWindow>,
    now: u64,
) {
    let reading = current.iter().find(|r| r.id == first_id);
    for wp in &m.window_ping {
        let pinged_at = config::plugin_window_pinged_at(&m.id, &wp.window);
        // Remembered length first, the same order `[ping]`'s path asks in:
        // `written` holds what this very tick recorded.
        let declared_key = m
            .windows
            .iter()
            .enumerate()
            .find(|(_, w)| !w.id.is_empty() && w.id == wp.window)
            .map(|(i, w)| tickover::plugin::window_key(w, i));
        let Some(declared_key) = declared_key else {
            continue;
        };
        let seen_window = written
            .get(&(m.id.clone(), first_id.to_string(), declared_key.clone()))
            .copied()
            .or_else(|| seen_window_for(m, first_id, &declared_key));
        let Some(window) = named_ping_window(
            m,
            reading,
            &wp.window,
            seen_window.as_ref().and_then(|s| s.period_minutes),
        ) else {
            continue;
        };
        if !ping_due(
            window.used_percent,
            window.resets_at,
            window.period_minutes,
            seen_window.map_or(0, |s| s.at),
            pinged_at,
            now,
        ) {
            continue;
        }
        // Asked only once a window is due, as on `[ping]`'s path; a
        // `Pending` or `Unreachable` answer leaves the record untouched, so
        // the window stays due for a later tick.
        if ping_network_gate(&m.id, ping_host(m).as_deref()) != PingNetwork::Reachable {
            return;
        }
        let Some(bin) = ping_binary(&m.id, &wp.bin) else {
            continue;
        };
        diag::line(format!(
            "auto-ping: {} window {} is empty, running {}",
            m.id, wp.window, wp.bin
        ));
        window_pinged_at_while(&m.id, &wp.window, now, || {
            spawn_hello(bin, wp.args.clone(), None)
        });
    }
}

// ── Seen-window registry ────────────────────────────────────────────────────
//
// One record of what each provider last *stated* about each of its quota
// windows, kept on disk (`config`'s `plugin.<id>.seen.…` keys). Two features
// read it, and they read the same entry: the auto-ping, to know where the
// boundary of a window that has stopped being reported was, and the panel, to
// keep drawing a row for a window the provider has gone quiet about. They must
// not disagree about whether a window was ever seen — one registry is what
// makes that impossible rather than merely unlikely.
//
// They do reach different conclusions from it, and deliberately so: see
// [`SEEN_WINDOW_TTL_PERIODS`].

/// Whether the registry remembers a window of this role at all. `Extra` is
/// the answer rather than an omission: a per-model allowance is a row the
/// provider may withdraw at any time — `plugins/codex.toml` promises exactly
/// that — so remembering it would both contradict the manifest and let keys
/// pile up for every model that ever appeared.
fn seen_remembers_role(role: Role) -> bool {
    !matches!(role, Role::Extra)
}

/// One window of one reading, as the provider currently states it — what the
/// registry would record if this is the newest it has heard.
///
/// Carries the manifest it was resolved from rather than just its id, so the
/// writer doesn't run [`owning_manifest`] a second time for a reading it has
/// already matched — this runs on the one-second tick.
#[derive(Debug, Clone, PartialEq)]
struct SeenRecord<'a> {
    manifest: &'a PluginManifest,
    reading_id: String,
    role: Role,
    /// The window's own key (`Window::key`, `<entry>:`-shaped), not its
    /// role's: nothing caps how many `secondary` windows a manifest may
    /// declare, and two of them filed under one role key would share a
    /// single record — the second's boundary silently merged into the
    /// first's. Every `SeenRecord` that exists has already passed the
    /// `Role::Extra` filter in `seen_records`, so `role` never reaches a
    /// consumer without a key to go with it.
    key: String,
    seen: config::SeenWindow,
}

/// Everything the current readings state about their windows, ready for the
/// registry.
///
/// Pure, and separate from the writing, so the loop itself can be tested: pure
/// functions over scalars keep passing over a loop that never reaches them,
/// which is how the auto-ping's own window lookup was broken while every test
/// around it stayed green.
///
/// A reading with an `error` states nothing — a provider we could not read has
/// told us nothing about its quota, and recording a boundary on that guess is
/// exactly the reasoning the presence work removed everywhere else. Today an
/// errored reading carries no windows anyway; if that ever changes, this
/// check is what keeps this loop right when it does.
fn seen_records<'a>(
    plugins: &'a [PluginManifest],
    readings: &[ProviderReading],
) -> Vec<SeenRecord<'a>> {
    let mut out = Vec::new();
    for r in readings.iter().filter(|r| r.error.is_none()) {
        let Some(m) = owning_manifest(plugins, &r.id) else {
            continue;
        };
        for w in &r.windows {
            if !seen_remembers_role(w.role) {
                continue;
            }
            // `0` is filtered here for the same reason
            // `config::plugin_seen_window_for` filters it on the way back out:
            // a boundary of `0` and "the provider never stated one" have to
            // read back the same way, or a record built from it never once
            // compares equal to what a later read returns, and the write below
            // repeats every tick forever without ever being remembered.
            let Some(at) = w.resets_at.filter(|at| *at > 0) else {
                continue;
            };
            out.push(SeenRecord {
                manifest: m,
                reading_id: r.id.clone(),
                role: w.role,
                key: w.key.clone(),
                // The manifest is the fallback, never the source: only a
                // manifest whose window declares `period.mode = "assumed"` or
                // `"from_bounds"` has a length of its own to give, and the
                // windows that vanish read theirs out of the response (see
                // `config::SeenWindow::period_minutes`).
                seen: config::SeenWindow {
                    at,
                    period_minutes: w
                        .period_minutes
                        .or_else(|| declared_period_minutes(m, &w.key))
                        .filter(|m| *m > 0),
                },
            });
        }
    }
    out
}

/// The length a manifest fixes for one of its windows, if it fixes one at all.
/// Found by window key rather than by role: two `secondary` entries are legal,
/// and matching by role would hand whichever one sorts first's `assumed` to
/// whichever window happened to ask.
fn declared_period_minutes(m: &PluginManifest, window_key: &str) -> Option<u64> {
    let declared = m
        .windows
        .iter()
        .enumerate()
        .find(|(i, w)| tickover::plugin::window_key(w, *i) == window_key)
        .map(|(_, w)| w)?;
    match declared.period.mode {
        manifest::PeriodMode::Assumed | manifest::PeriodMode::FromBounds => declared.period.assumed,
        manifest::PeriodMode::FromField => None,
    }
}

/// What to record for a window the provider is stating now, or `None` when
/// there is nothing new to write.
///
/// Forwards only: a stale or cached reading must never move a boundary back
/// onto a window already dealt with, or the auto-ping would ping it twice.
///
/// **A length once learnt is never unlearnt.** A response that carries the
/// reset but not the length is not evidence that the window has no length —
/// and letting it clear the stored one would disable the panel's hysteresis
/// (which needs a length for its TTL) for as long as the provider kept omitting
/// it, which for the provider this exists for is *while the window is empty*:
/// precisely when the row is wanted. The length belongs to the kind of window,
/// not to the instance of it, so a newer reset inherits it; a provider that
/// really changes a window's length states the new one, and that replaces it.
///
/// The inheritance is unbounded, and the panel's TTL is computed from the
/// inherited number: a provider that both changed a window's length and stopped
/// stating it would keep the old one indefinitely. That is the accepted side of
/// the trade — the alternative, unlearning a length on any response that omits
/// it, is the defect this rule was written to remove.
///
/// A ceiling for when no period is known at all — a window whose length has
/// never been stated cannot be judged by "two periods", so it is judged
/// against this instead. Chosen a little past the longest period this app
/// actually knows of (Codex's weekly window), so a window with no length yet
/// is never held to a tighter bound than one that has already stated its
/// longest.
const SEEN_AT_MAX_DAYS_AHEAD_WITHOUT_A_PERIOD: u64 = 8;

/// Whether `at` is close enough to `now` to be worth remembering at all, given
/// what (if anything) is known about the window's length.
///
/// Two periods of whatever length is known, or [`SEEN_AT_MAX_DAYS_AHEAD_WITHOUT_A_PERIOD`]
/// days when none is: generous beside any real window, since the only thing
/// this stands between is a reset so implausible it can only be a bug —
/// `resets_at` sent in milliseconds, or a manifest's `period.assumed` so far
/// off that the arithmetic it feeds lands the boundary years out — not a
/// judgement call about how long a *real* subscription window is allowed to
/// run.
fn seen_at_is_plausible(at: u64, period_minutes: Option<u64>, now: u64) -> bool {
    let max_ahead = match period_minutes.filter(|m| *m > 0) {
        Some(m) => m.saturating_mul(60).saturating_mul(2),
        None => SEEN_AT_MAX_DAYS_AHEAD_WITHOUT_A_PERIOD * 24 * 3600,
    };
    at <= now.saturating_add(max_ahead)
}
fn seen_merge(
    previous: Option<config::SeenWindow>,
    stated: config::SeenWindow,
    now: u64,
) -> Option<config::SeenWindow> {
    // Whichever of the two states a length, since that is the length the
    // window on disk will actually end up with either way — see the
    // inheritance below.
    let period = stated
        .period_minutes
        .or(previous.and_then(|p| p.period_minutes));
    if !seen_at_is_plausible(stated.at, period, now) {
        // A reading this implausible is worth nothing: recording it — even
        // as a rejected-for-being-stale comparison a later, honest reading
        // would have to beat — is exactly how a single bad response used to
        // poison the registry until a hand edit.
        return None;
    }
    let Some(previous) = previous else {
        return Some(stated);
    };
    if stated.at < previous.at {
        // Forward-only, with one exception: a `previous` that is itself
        // implausible has no claim on being "newer" that a smaller, honest
        // value should have to lose to. This is the registry's only way
        // back from a poisoned entry — nothing else in this loop ever moves
        // a boundary backward.
        if seen_at_is_plausible(previous.at, period, now) {
            return None;
        }
    }
    let merged = config::SeenWindow {
        at: stated.at,
        period_minutes: stated.period_minutes.or(previous.period_minutes),
    };
    (merged != previous).then_some(merged)
}

/// Resolve the registry entry for one window, falling back to the pre-registry
/// key (`plugin.<id>.seen_window`) for the one window it used to hold.
///
/// Pure half, so both the fallback and its bounds are testable: `legacy_at`
/// reads that key and `legacy_is_this_window` says whether this is the window
/// it was about. Without the fallback, the first launch after an upgrade would
/// forget the boundary of a window that has already vanished — reproducing
/// exactly the silent auto-ping failure `a870bae` was written to fix — and it
/// would stay forgotten, because a provider reporting nothing has nothing to
/// remind us with.
///
/// Both are closures rather than values because this runs several times a
/// second and neither is free — one parses `config.json` again, the other
/// builds a reading id to compare. Nothing about the old key is touched once
/// the registry has an entry of its own.
fn seen_window_from(
    entry: Option<config::SeenWindow>,
    legacy_at: impl FnOnce() -> u64,
    legacy_is_this_window: impl FnOnce() -> bool,
) -> Option<config::SeenWindow> {
    if let Some(entry) = entry {
        return Some(entry);
    }
    if !legacy_is_this_window() {
        return None;
    }
    match legacy_at() {
        0 => None,
        // No length was stored beside it, and none is invented here: the
        // provider states one again the moment it reports the window.
        at => Some(config::SeenWindow {
            at,
            period_minutes: None,
        }),
    }
}

/// The declared primary window's registry key, if this manifest declares one.
fn primary_window_key(m: &PluginManifest) -> Option<String> {
    m.windows
        .iter()
        .enumerate()
        .find(|(_, w)| w.role == manifest::Role::Primary)
        .map(|(i, w)| tickover::plugin::window_key(w, i))
}

/// What the registry knows about one window of one reading of a known plugin.
/// **The single place either feature asks** — see the section comment above.
fn seen_window_for(
    m: &PluginManifest,
    reading_id: &str,
    window_key: &str,
) -> Option<config::SeenWindow> {
    seen_window_from(
        config::plugin_seen_window_for(&m.id, reading_id, window_key),
        || config::plugin_seen_window(&m.id),
        // The pre-registry key (`plugin.<id>.seen_window`) only ever held the
        // primary window of the plugin's first surface, so the fallback
        // answers for exactly that one window and no other.
        || {
            primary_window_key(m).as_deref() == Some(window_key)
                && first_surface_reading_id(m).as_deref() == Some(reading_id)
        },
    )
}

/// Record what every reading currently states about its windows.
///
/// Runs for every plugin with a reading, not only ones with a `[ping]` section:
/// the panel's hysteresis needs the boundary of any provider that goes quiet,
/// and a registry only third-party manifests happened to be excluded from would
/// have failed silently for exactly them.
///
/// `now` comes from the caller rather than being read again here: it is the
/// same tick's `now_unix()` the auto-ping loop right after this one uses, so a
/// reading judged implausible-far-out by [`seen_at_is_plausible`] cannot
/// disagree with itself between the two calls.
///
/// Returns exactly what it just wrote, keyed the same way the registry
/// itself is (`plugin id`, `reading id`, `window key`) — the auto-ping loop
/// right after this call asks [`seen_window_for`] about a window this call may have
/// *just* recorded, and `config`'s own cache (see `config::with_config`) only
/// remembers one parsed copy of the whole file: the write above already threw
/// it out, so asking again would reread and reparse `config.json` a second
/// time in the same tick for an answer this call already has in hand. Handing
/// it back is what lets that second ask be a map lookup instead — see the
/// call site's own comment for why a *stale* map would be worse than no map
/// at all.
fn record_seen_windows(
    plugins: &[PluginManifest],
    readings: &[ProviderReading],
    now: u64,
) -> HashMap<(String, String, String), config::SeenWindow> {
    let mut written = HashMap::new();
    for rec in seen_writes(seen_records(plugins, readings), seen_window_for, now) {
        config::set_plugin_seen_window_for(&rec.manifest.id, &rec.reading_id, &rec.key, rec.seen);
        written.insert(
            (rec.manifest.id.clone(), rec.reading_id.clone(), rec.key),
            rec.seen,
        );
    }
    written
}

/// Which of the stated windows are actually worth writing, given what the
/// registry already holds (`previous`, production's [`seen_window_for`]).
///
/// A seam rather than a loop body, because "an unchanged reading costs no write"
/// is the property the whole `seen_merge` comparison exists for, and it is a
/// property of *this loop* — a pure function over scalars keeps passing over a
/// loop that never consults it, which is how this project's auto-ping was once
/// broken with every test around it green. Tests cannot reach `config.json`
/// from here (its path override is `#[cfg(test)]`-local to that module), so the
/// decision comes out and the writing stays behind.
fn seen_writes<'a>(
    stated: Vec<SeenRecord<'a>>,
    previous: impl Fn(&PluginManifest, &str, &str) -> Option<config::SeenWindow>,
    now: u64,
) -> Vec<SeenRecord<'a>> {
    let mut out: Vec<SeenRecord<'a>> = Vec::new();
    for rec in stated {
        // At most one write per remembered window, however many times the
        // reading restates it. Each record is otherwise compared against
        // what is *on disk*, which the earlier records of this same tick
        // have not reached yet — left alone the last would win rather than
        // the newest, so an older boundary could overwrite a newer one:
        // forward-only, undone by a loop. Compared on the window *key*, so
        // two genuinely different windows of one role (nothing caps
        // `secondary`) keep separate records rather than folding together.
        let same = out.iter().position(|w| {
            w.manifest.id == rec.manifest.id && w.reading_id == rec.reading_id && w.key == rec.key
        });
        let known = match same {
            Some(i) => Some(out[i].seen),
            None => previous(rec.manifest, &rec.reading_id, &rec.key),
        };
        let Some(merged) = seen_merge(known, rec.seen, now) else {
            continue;
        };
        match same {
            Some(i) => out[i].seen = merged,
            None => out.push(SeenRecord {
                seen: merged,
                ..rec
            }),
        }
    }
    out
}

/// Window length assumed when neither the reading nor the registry states
/// one — a window this app has never yet seen stated at all, so there is no
/// remembered [`config::SeenWindow::period_minutes`] for [`ping_window`] to
/// fall back to either. It bounds the retry cadence below, so it is a rate
/// limit as much as a guess: at worst one ping per five hours, until the
/// provider states the window's real length and the registry starts
/// remembering it.
const ASSUMED_WINDOW_SECS: u64 = 5 * 3600;

/// How far after a ping a window may still begin and count as the window that
/// ping started.
///
/// `pinged_at` is recorded when the command is launched; the request it makes
/// lands seconds later, after a process has been spawned and a model has
/// answered. A provider that anchors the new window on that arrival — rather
/// than on the boundary the old one ended at — therefore reports a window
/// starting *after* our own ping, which without this would read as a second
/// empty window and be pinged again. Two minutes is enormous beside a
/// five-hour window and larger than any spawn-and-answer takes.
const PING_GRACE_SECS: u64 = 120;

/// The floor under [`ping_due`]'s whole arithmetic: whatever `window_start`
/// and a `pinged_at` claim about when a window began, this plugin is never
/// pinged twice inside one of these. Ten minutes is generous beside the grace
/// above — it exists for a different failure than [`PING_GRACE_SECS`] does.
///
/// The grace tells apart two *correct* readings of one window. This floor
/// assumes nothing about correctness at all: it is what actually stopped the
/// storm a manifest declaring an implausibly short `period.assumed`, or a
/// provider sending `resets_at` in milliseconds, used to cause — `start`
/// computed from either lands far on the wrong side of `now`, and without a
/// floor the loop above (`config::plugin_pinged_at` read fresh, compared,
/// and — on every tick where the comparison came out wrong — written back to
/// `now`) fires again on the very next tick, and the one after that, for as
/// long as the bad arithmetic keeps saying so: on the order of an entire
/// window's worth of one-second ticks, each one a spawned process and a
/// config.json rewrite. Fixing `window_start`'s arithmetic closes the
/// specific shapes this rule was found from; a hard floor stands regardless
/// of whether some other shape of manifest or response finds a new one.
const PING_MIN_INTERVAL_SECS: u64 = 10 * 60;

/// When the 5-hour window currently on screen began, or `None` when the
/// arithmetic below cannot place `now` inside a window at all — which
/// [`ping_due`] then reads as "nothing to ping for", the same as any other
/// unreadable state.
///
/// Two shapes, because a provider names the same window differently before and
/// after it starts reporting it:
///
/// * **Stated** (`resets_at = Some`) — the window ends there and began one
///   period earlier, *provided* that arithmetic actually places `now` inside
///   it: `now` must be before the reset and no earlier than the computed
///   start. Without both checks, a manifest whose `period.assumed` is far
///   shorter than the real window (or a provider whose `resets_at` arrives in
///   milliseconds rather than seconds — a valid `u64` either way, just wrong
///   by three orders of magnitude) computes a `start` nowhere near `now`, and
///   nothing before this stopped it: `resets_at` alone was never a promise
///   that the window it names has begun. Claude is always in this shape,
///   including at 0% used, and a live window always satisfies both checks
///   trivially — the boundary they add is unreachable for anything actually
///   running.
/// * **Vanished** (`resets_at = None`) — Codex reports no 5-hour window at all
///   once it has nothing to report, so the window that is running now is the
///   one that began when the last *stated* reset passed (`seen_window`). Past
///   that, the boundary is projected forward a period at a time: without that,
///   a ping that failed to start a window would leave the boundary frozen at a
///   value already recorded as pinged, and the provider — silent precisely
///   because no window started — would never supply a newer one. The retry
///   would then never come, which is the failure this whole rule exists to
///   remove. The projection is built from `now` and can only land at or
///   before it, so this shape needs no extra check of its own.
fn window_start(
    resets_at: Option<u64>,
    period_secs: u64,
    seen_window: u64,
    now: u64,
) -> Option<u64> {
    match resets_at {
        Some(reset) => {
            if now >= reset {
                return None;
            }
            let start = reset.saturating_sub(period_secs);
            if start > now {
                return None;
            }
            Some(start)
        }
        None => {
            if seen_window == 0 || now < seen_window {
                return None;
            }
            Some(seen_window + (now - seen_window) / period_secs * period_secs)
        }
    }
}

/// Whether the auto-ping is due: **this window is empty and has not been
/// pinged since it began**.
///
/// The condition is a *state*, not an *edge* ("the reset just passed"). An edge
/// is only observable by a process awake at that instant, so a Mac asleep at
/// the boundary — or an app started a minute later — missed the ping for good,
/// which is exactly what used to happen. A state is still true afterwards, so
/// the ping goes out late instead of not at all.
///
/// De-duplication is by time rather than by window identity
/// (`config::plugin_pinged_at` against [`window_start`], plus
/// [`PING_GRACE_SECS`]): a ping fired inside the current window — or in the two
/// minutes before it began — has already done its job, whichever of the two
/// shapes above the reading was in when it fired. That is what stops Codex
/// being pinged twice: once while it reported nothing, then again a moment
/// later when it began reporting the window our own ping had just started,
/// still rounded to 0% used.
///
/// [`PING_MIN_INTERVAL_SECS`] sits under that comparison rather than beside
/// it: whatever `window_start` says, and however `pinged_at` compares to it,
/// nothing here fires again inside that floor. `pinged_at` itself is clamped
/// to `now` first — a value from the future can only reach here from a
/// hand-edited config.json, since nothing this app writes is ever ahead of
/// its own clock, and unclamped it would read as "pinged just now" for as
/// long as `now` takes to catch up to it, which for a wildly wrong edit could
/// be a long time; clamped, it reads as exactly that from this call onward,
/// which is the same state a real ping just having fired would leave.
fn ping_due(
    used_percent: Option<f64>,
    resets_at: Option<u64>,
    period_minutes: Option<u64>,
    seen_window: u64,
    pinged_at: u64,
    now: u64,
) -> bool {
    // "Empty" has to mean *definitely* empty: no figure at all, or one that is
    // exactly zero. A NaN fails this comparison as it fails every other, and
    // so counts as busy — a figure that cannot be read must never spend
    // quota. Not `<= 0.0`: both engines clamp a reported percentage to
    // 0..100 before it ever reaches here, so negative is not a real reading
    // to treat as extra-empty, only a bug somewhere upstream of this
    // function — and a bug that quietly still fires the ping is the harder
    // one to notice.
    let empty = match used_percent {
        None => true,
        Some(used) => used == 0.0,
    };
    if !empty {
        return false;
    }
    let pinged_at = pinged_at.min(now);
    if now.saturating_sub(pinged_at) < PING_MIN_INTERVAL_SECS {
        return false;
    }
    let period = period_minutes
        .filter(|m| *m > 0)
        .map_or(ASSUMED_WINDOW_SECS, |m| m.saturating_mul(60));
    let Some(start) = window_start(resets_at, period, seen_window, now) else {
        return false;
    };
    if pinged_at.saturating_add(PING_GRACE_SECS) >= start {
        return false;
    }
    // A window that "began" within the floor of now, still empty, is either
    // one that really did just begin or one whose reset moves with the clock
    // because nothing has started it — Antigravity's shape for an unstarted
    // window is a reset exactly one period from the moment of the reading.
    // The two cannot be told apart from one reading, and only the second
    // matters here: read as stated, it "began" again on every reading, so a
    // ping that failed to start it (a retired `--model` is refused with exit
    // 1) was owed again each time the floor above passed — a process every
    // ten minutes, indefinitely. So a fresh-looking start owes a ping only a
    // full period after the last one, the same retry a silent Codex window
    // gets from `window_start`'s projection. Only for a *stated* reset: a
    // vanished one already retries a period apart through that projection,
    // whose boundary lands within the floor of `now` on every retry by
    // construction. A stated window that genuinely began just now loses
    // nothing by it: a ping that started a window is at least a period
    // behind the next boundary, so only a ping that achieved nothing — or
    // one sent into a window already running at a rounded 0% — is ever held
    // back.
    if pinged_at > 0
        && resets_at.is_some()
        && now.saturating_sub(start) < PING_MIN_INTERVAL_SECS
        && now.saturating_sub(pinged_at) < period
    {
        return false;
    }
    true
}

/// How many renewal attempts one distinct `TokenRenewal` value spends at the
/// fast, ten-minute cadence before [`renewal_ping_due`] drops to the slow one
/// ([`RENEWAL_SLOW_INTERVAL_SECS`]) instead of giving up on it — see that
/// function's own doc. A run that exits `0` never spends one of these at all
/// (it keeps the older, once-per-token rule below this bound); only a run
/// that ends without success (a non-zero exit, a deadline kill, or a failure
/// to spawn the CLI in the first place — see [`RenewalPingOutcome`]) counts
/// against it. Three, not one, because a run can fail for a reason that has
/// nothing to do with the token itself (a transient network error, the CLI
/// momentarily unable to reach its own auth endpoint) and a single bad run
/// must not slow a token's retries to an hour apart over one bad roll.
/// Retries never stop, past it or otherwise: a token this app genuinely
/// cannot renew (the CLI itself needs an interactive login) still gets
/// retried, just an hour apart instead of ten minutes, for as long as it
/// stays unrenewed — the price of never leaving a renewable token to sit
/// lapsed until someone happens to run the CLI by hand.
const RENEWAL_FAST_ATTEMPTS: u8 = 3;

/// How often a renewal is retried once [`RENEWAL_FAST_ATTEMPTS`] failed runs
/// have been spent on one token — see [`renewal_ping_due`]. An hour, not ten
/// minutes: a token the CLI cannot renew at all (its own refresh has expired
/// too and it now needs an interactive login) costs one short run an hour,
/// indefinitely, rather than either going unrenewed until a person happens
/// to run the CLI by hand, or spending a process every floor forever.
const RENEWAL_SLOW_INTERVAL_SECS: u64 = 3600;

/// [`LAST_RENEWED_FOR`]'s per-surface memory of one `TokenRenewal`'s renewal
/// attempts — replaces a bare `TokenRenewal` now that a lapsed token may be
/// retried rather than pinged exactly once. `renewal` is what the classic
/// once-per-token dedup still compares (a different value always resets
/// `attempts`/`last_run_failed`, the same as the old bare-value memory did);
/// `attempts` counts how many runs [`credit_renewal`] has started for this
/// exact `renewal`, never capped — it only decides which of
/// [`renewal_ping_due`]'s two cadences a retry falls under, the fast one
/// below [`RENEWAL_FAST_ATTEMPTS`] and the slow one past it;
/// `last_run_failed` is set
/// by [`report_renewal_outcome`] once the most recent attempt's fate is
/// known, and is what tells [`renewal_ping_due`] a retry is wanted at all —
/// a run that is still in flight, or that exited `0`, leaves it `false`
/// (crediting an attempt always clears it first; only a report of an
/// unsuccessful end sets it), which is what keeps a successful renewal (or
/// one whose outcome this app never hears back from) at the original
/// once-per-token bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RenewalRecord {
    renewal: TokenRenewal,
    attempts: u8,
    last_run_failed: bool,
}

/// Whether a renewal ping (see `[ping] renews_token`,
/// `model::TokenRenewal`) is due — the floor it shares with [`ping_due`]
/// ([`PING_MIN_INTERVAL_SECS`]), *and* a backoff `ping_due` has no equivalent
/// of: neither a lapsed auth chain nor a bare 401 names a window to be empty
/// or a boundary to have passed, so left at the floor alone this would spend
/// a process every ten minutes for as long as the token stayed unrenewed —
/// including for a token the CLI cannot renew either (its own refresh token
/// has expired too, say, and it now needs an interactive login), for as long
/// as nobody happens to run it by hand. `renewal` (the *current* reading's
/// own `TokenRenewal`) and `stored` (this reading's own [`RenewalRecord`] in
/// `main.rs`'s in-memory memory of it — see [`LAST_RENEWED_FOR`]) answer
/// that: due once per distinct reading — or, once `stored.last_run_failed`
/// says the one attempt already spent on it did not succeed, due again once
/// the cadence `stored.attempts` has earned passes: [`PING_MIN_INTERVAL_SECS`]
/// while it is below [`RENEWAL_FAST_ATTEMPTS`], [`RENEWAL_SLOW_INTERVAL_SECS`]
/// past it — never refused outright, so a token this app genuinely cannot
/// renew is retried an hour apart, indefinitely, rather than left to sit
/// unrenewed until a person happens to run the CLI. `renewal` is compared
/// against `stored.renewal` as the whole `TokenRenewal` value (it is
/// `Copy`/`Eq`) rather than an extracted `u64`, so `Lapsed { expires_at: 42
/// }` and `Unauthorized { token_hash: 42 }` can never be mistaken for the
/// same key merely because the numbers inside them happen to collide.
///
/// A different `renewal` than `stored.renewal` is always due (subject to the
/// floor) regardless of `stored`'s own attempt count — a token that lapsed
/// again after being renewed, or renewed a different way, starts its own
/// schedule rather than inheriting what an unrelated earlier lapse spent.
///
/// `pinged_at` is clamped to `now` first for the same reason `ping_due`
/// clamps it: a `config.json` hand-edited into the future must not read as
/// "just pinged" for longer than it takes `now` to catch up.
fn renewal_ping_due(
    pinged_at: u64,
    now: u64,
    renewal: Option<TokenRenewal>,
    stored: Option<RenewalRecord>,
) -> bool {
    let interval = match (renewal, stored) {
        (Some(renewal), Some(stored)) if renewal == stored.renewal => {
            if !stored.last_run_failed {
                return false;
            }
            if stored.attempts < RENEWAL_FAST_ATTEMPTS {
                PING_MIN_INTERVAL_SECS
            } else {
                RENEWAL_SLOW_INTERVAL_SECS
            }
        }
        _ => PING_MIN_INTERVAL_SECS,
    };
    now.saturating_sub(pinged_at.min(now)) >= interval
}

/// Per-surface memory of the [`RenewalRecord`] a renewal ping was last
/// credited for — read and written only by [`renewal_ping_due`]'s caller,
/// never by that pure function itself. Credited by [`credit_renewal`]
/// *before* an attempt runs, not after (see that function's own doc for
/// why), marked failed by [`report_renewal_outcome`] once the attempt's own
/// fate is known, and undone entirely by [`uncredit_renewal`] if the attempt
/// turns out never to have actually run at all — so what this remembers is
/// not quite "the outcome of the last attempt" so much as "credited, and
/// what is known about it since". Keyed by *surface* reading id
/// (`main.rs::surface_reading_id`, e.g. `"claude-cli"`), not by plugin id: a
/// plugin with two renewal-eligible surfaces can have two tokens lapsing on
/// independent schedules, and one shared slot would let recording one
/// surface's renewal silently overwrite — and so re-arm — the other's, even
/// though its own token never changed.
/// In-memory only, unlike `config::plugin_pinged_at`: it exists purely to
/// pick which cadence a token that stays unrenewed gets retried at (see
/// [`renewal_ping_due`]'s own doc). Losing it on restart resets `attempts`
/// to zero, so the retries that follow run at the fast, ten-minute cadence
/// again for a while rather than picking up the slow one where they left
/// off — never fewer retries than before, only possibly a few extra ones in
/// the following hour, never a missing one — and once the CLI does renew
/// the token, its declared expiry (or, after a 401, the token itself)
/// changes, and a later lapse is a different value that starts its own
/// fresh schedule regardless of what this remembers.
static LAST_RENEWED_FOR: Mutex<Option<HashMap<String, RenewalRecord>>> = Mutex::new(None);

/// The [`RenewalRecord`] [`LAST_RENEWED_FOR`] remembers for one surface
/// reading id, if any — see that static's own doc.
fn last_renewed_for(surface_key: &str) -> Option<RenewalRecord> {
    LAST_RENEWED_FOR
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|m| m.get(surface_key).copied())
}

/// Records an attempt at `renewal` in [`LAST_RENEWED_FOR`] for
/// `surface_key`, returning both the [`RenewalRecord`] that stood there
/// before this call (`None` if nothing did) and the one just stored — read
/// and written under the same lock acquisition, so a caller that needs both
/// never has to pair this with a separate, separately-timed
/// [`last_renewed_for`] read of its own (see [`run_renewal_ping`]'s own doc
/// for why that separate read is unsafe). Starts `attempts` at `1` with
/// `last_run_failed = false` when nothing was recorded yet, or when what was
/// recorded named a *different* `renewal` (a fresh token gets its own fresh
/// budget); adds one to the existing `attempts` (still clearing
/// `last_run_failed`) when the record already named this exact `renewal` —
/// a retry [`renewal_ping_due`] only allowed because the previous attempt
/// had ended without success.
///
/// Called *before* [`spawn_hello`] is even asked to attempt anything (right
/// after `config::set_plugin_pinged_at`, at the tick's one call site that
/// credits a renewal at all), never after: `Command::spawn`'s own failure
/// happens asynchronously, on [`spawn_hello`]'s background thread, and can
/// run — and call [`report_renewal_outcome`] — before the tick's own thread
/// would otherwise get around to crediting anything. Crediting first,
/// unconditionally, and correcting afterward on whichever side notices what
/// actually happened, is the only ordering of the two that cannot lose:
/// crediting *after* risks landing behind a report that found nothing yet
/// to update, which leaves this attempt looking like it never ran at all.
fn credit_renewal(
    surface_key: &str,
    renewal: TokenRenewal,
) -> (Option<RenewalRecord>, RenewalRecord) {
    let mut guard = LAST_RENEWED_FOR.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    let previous = map.get(surface_key).copied();
    let attempts = match previous {
        Some(prev) if prev.renewal == renewal => prev.attempts.saturating_add(1),
        _ => 1,
    };
    let record = RenewalRecord {
        renewal,
        attempts,
        last_run_failed: false,
    };
    map.insert(surface_key.to_string(), record);
    (previous, record)
}

/// Marks the [`RenewalRecord`] [`credit_renewal`] stored for `surface_key`
/// as failed, so a later tick's [`renewal_ping_due`] can allow a retry — but
/// only if that record still equals `credited` in full (`renewal`,
/// `attempts` and `last_run_failed` together), the exact value
/// [`credit_renewal`] returned for this attempt — the same whole-record
/// guard [`uncredit_renewal`] already uses, and for the same reason: a later
/// credit for a *different* signal on the same surface, or a later attempt
/// at the same `renewal` (a higher `attempts`, from a retry this report
/// predates), must never be marked failed by a report about a wholly earlier
/// attempt. Comparing only `renewal` would miss that second case — two
/// attempts at the same lapsed token share one `renewal` value and differ
/// only in `attempts`. [`spawn_hello`] calls this for every outcome its own
/// run can end in — both where `Command::spawn` itself fails and where
/// [`run_with_deadline`] returns — and this function is what returns early,
/// before ever taking the lock, for the one outcome that must leave
/// `last_run_failed` alone: [`RenewalPingOutcome::Exited`] with a success
/// status, which is exactly what keeps a successfully renewed token at the
/// original once-per-token bound.
fn report_renewal_outcome(surface_key: &str, credited: RenewalRecord, outcome: RenewalPingOutcome) {
    if matches!(outcome, RenewalPingOutcome::Exited(status) if status.success()) {
        return;
    }
    let mut guard = LAST_RENEWED_FOR.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = guard.as_mut() {
        if let Some(record) = map.get_mut(surface_key) {
            if *record == credited {
                record.last_run_failed = true;
            }
        }
    }
}

/// Undoes [`credit_renewal`] for `surface_key`, restoring whatever
/// [`RenewalRecord`] `previous` says stood there before it — `None` when
/// nothing did, in which case the entry is removed outright rather than
/// left at some record that was never genuinely there. Never an
/// unconditional write: only applied if the entry still holds exactly
/// `credited`, the [`RenewalRecord`] [`credit_renewal`] itself just
/// returned for this attempt. That equality check is what keeps this safe
/// regardless of exactly when it runs relative to anything else touching
/// this key — a later tick's own genuine attempt (a different `attempts`
/// count, even for the same `renewal`) is never erased by an undo about a
/// wholly earlier one.
///
/// Called from exactly one place — the tick's own thread, inside
/// [`run_renewal_ping`], when [`spawn_hello`] returns `false` (no working
/// directory available, or the background thread itself failed to start,
/// so nothing will ever run to report an outcome on this attempt's behalf
/// at all). A missing `[ping]` binary is caught earlier, by
/// [`ping_binary`], before [`credit_renewal`] is ever called — so it never
/// reaches this function at all, having nothing to undo. A `Command::spawn`
/// failure *inside* [`spawn_hello`]'s background thread is not this case any
/// more — a binary that exists but can't actually be executed (permission
/// denied, wrong architecture) is a real attempt that ended without
/// success, reported through [`report_renewal_outcome`] instead so it still
/// counts as a spent attempt — what steers [`renewal_ping_due`] from its fast
/// cadence to its slow one, rather than retrying every ten minutes forever.
fn uncredit_renewal(surface_key: &str, credited: RenewalRecord, previous: Option<RenewalRecord>) {
    let mut guard = LAST_RENEWED_FOR.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = guard.as_mut() {
        if map.get(surface_key) == Some(&credited) {
            match previous {
                Some(previous) => {
                    map.insert(surface_key.to_string(), previous);
                }
                None => {
                    map.remove(surface_key);
                }
            }
        }
    }
}

/// What the tick's renewal branch should do this tick for one surface's
/// reading, decided purely from it and this app's own memory — before any
/// process is spawned. Pulled out of the tick loop (which lives inside a
/// closure inside `main()` and so cannot itself be unit tested) so the
/// decision has a name and a test, and so the loop's own `continue` can be
/// written against it rather than against `renewal_ping_due` directly. See
/// [`classify_renewal_across_surfaces`] for how a plugin with more than one
/// renewal-eligible surface combines several of these into the one
/// due-or-not decision the tick actually acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenewalOutcome {
    /// This reading carries no renewal signal at all
    /// (`model::TokenRenewal::No`, or no surface reading found) — nothing to
    /// do here; the tick's window-ping path runs exactly as it would for any
    /// other plugin.
    NotWanted,
    /// A renewal is wanted, but [`renewal_ping_due`] says not yet — inside
    /// the shared floor, or already pinged for this exact reading. **Must
    /// not** `continue` past the window-ping path below it: a plugin whose
    /// token just lapsed is exactly the plugin whose empty-window ping
    /// matters most, and a renewal merely being on cooldown must never
    /// suppress that too.
    Suppressed,
    /// Due: the caller should [`credit_renewal`] *before* attempting
    /// [`spawn_hello`], then [`uncredit_renewal`] if that attempt turns out
    /// not to have actually run (see both functions' own docs for why that
    /// order, not the reverse). Carried here (rather than re-derived after
    /// the fact) since the classification already had it in hand to ask
    /// `renewal_ping_due`.
    Due { renewal: TokenRenewal },
}

/// [`RenewalOutcome`] for one surface's reading: `None`, or
/// `Some(TokenRenewal::No)`, reads as [`RenewalOutcome::NotWanted`];
/// otherwise `renewal` is compared against `stored` through
/// [`renewal_ping_due`] to tell [`RenewalOutcome::Suppressed`] from
/// [`RenewalOutcome::Due`]. `TokenRenewal::No` inside `Some` cannot reach
/// the `Suppressed`/`Due` branches through the tick's own scan (which only
/// ever passes a surface's reading here at all when it isn't `No`), but
/// reads as `NotWanted` all the same rather than panicking on a shape that
/// should not occur.
fn classify_renewal(
    renewal: Option<TokenRenewal>,
    pinged_at: u64,
    now: u64,
    stored: Option<RenewalRecord>,
) -> RenewalOutcome {
    let renewal = match renewal {
        Some(TokenRenewal::No) | None => return RenewalOutcome::NotWanted,
        Some(renewal) => renewal,
    };
    if renewal_ping_due(pinged_at, now, Some(renewal), stored) {
        RenewalOutcome::Due { renewal }
    } else {
        RenewalOutcome::Suppressed
    }
}

/// [`classify_renewal`] applied to every renewal-eligible surface a plugin
/// reports on this tick (`surfaces`, in `m.surface` order, each paired with
/// its own current `TokenRenewal` reading), not just the first with a
/// signal — each looked up against its *own* [`LAST_RENEWED_FOR`] entry via
/// `last_renewed_for` (a plain function reference in production,
/// `main.rs::last_renewed_for`; a closure over a fixed map in tests), since
/// two renewal-eligible surfaces on one plugin can carry two *different*
/// `TokenRenewal` values lapsing on independent schedules, and only one of
/// the two might already be suppressed. Stopping the scan at the first
/// surface with any signal, suppressed or not, would let an earlier
/// surface's cooldown silently block a later surface's own, distinct
/// renewal — this walks every reading instead, sharing only `pinged_at`
/// (the plugin-wide floor `renewal_ping_due` and the window ping both
/// respect) across all of them, and returns the surface key and
/// `TokenRenewal` of the first one [`classify_renewal`] finds
/// [`RenewalOutcome::Due`], if any — `None` otherwise, whether because
/// nothing was wanted or because every surface that wanted a renewal is
/// still on cooldown — the shared floor, or the slower hourly cadence
/// [`renewal_ping_due`] drops to once its own [`RENEWAL_FAST_ATTEMPTS`]
/// failed attempts are spent (the tick's own caller treats every reason the
/// same: nothing to do). At most one ping fires per tick
/// regardless of how many surfaces are eligible, the same floor
/// `renewal_ping_due` already enforces per surface.
///
/// The surface keys `surfaces` carries in are reading ids
/// (`main.rs::surface_reading_id`), which the loaded plugin set already
/// guarantees unique across every plugin (`dedup_plugin_ids` drops a whole
/// manifest sooner than let two readings share one id) — so one flat
/// `LAST_RENEWED_FOR` map keyed on them, with no plugin id folded in, can
/// never let one plugin's surface collide with another's.
fn classify_renewal_across_surfaces(
    surfaces: impl IntoIterator<Item = (String, Option<TokenRenewal>)>,
    pinged_at: u64,
    now: u64,
    last_renewed_for: impl Fn(&str) -> Option<RenewalRecord>,
) -> Option<(String, TokenRenewal)> {
    for (surface_key, renewal) in surfaces {
        let last = last_renewed_for(&surface_key);
        if let RenewalOutcome::Due { renewal } = classify_renewal(renewal, pinged_at, now, last) {
            return Some((surface_key, renewal));
        }
    }
    None
}

/// Whether a plugin's auto-ping may fire at all: both its master enable and
/// its per-plugin ping toggle must be on. Asked fresh on every one-second
/// tick, not armed once and left to fire later — there is no delay between
/// deciding and running, so a plugin disabled (or its ping switched off) a
/// moment ago is simply not asked again.
fn plugin_ping_armed(enabled: bool, ping_on: bool) -> bool {
    enabled && ping_on
}

// ── Provider model building ──────────────────────────────────────────────────

/// Whether rebuilding the Slint model is worth doing right now: `visible` —
/// the popover is on screen and could otherwise show a tick-old number — or
/// `forced` — it is about to be shown and would open on a tick-old number the
/// instant it appeared, whether or not it happened to already be on screen.
/// The tick's own gate and three of the five `present_popover` call sites go
/// through this same predicate; the other two are the startup-only ones
/// right after the unconditional first `refresh_model` — a popover shown
/// there is already caught up, with nothing left for this predicate to
/// decide. So "does a refresh belong here" has one answer for the tick and
/// for showing the panel again later, rather than a hidden agreement between
/// several `if`s that happen to match today.
fn should_refresh_panel(visible: bool, forced: bool) -> bool {
    visible || forced
}

/// What a second launch's note calls for, once `platform::take_show_request`
/// has actually consumed one this tick — `requested` is that call's own
/// answer, so this never re-asks it, and never runs when it was `false`.
/// `visible` is stale by the time either non-`None` case has run its own
/// side effects, the same way every other reader of it earlier in this tick
/// already is — nothing here relies on it staying accurate afterward.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ShowRequestAction {
    /// No note arrived this tick — `requested` was `false`.
    None,
    /// The window is already visible, just not necessarily on top of
    /// everything (dock mode, another app in front) — bring it forward
    /// rather than run the present-and-place sequence a hidden window needs.
    Raise,
    /// The window is hidden — show and place it fresh, the sequence every
    /// other presentation in this file already runs.
    Present,
}

/// `requested` came from `platform::take_show_request` itself consuming the
/// note — a request the tick's own `if` used to gate on `!visible` as well,
/// so one that arrived while the window was already up (buried, not
/// necessarily gone) read as nothing to do and the note was still spent for
/// nothing. [`ShowRequestAction::Raise`] is what a visible window gets
/// instead: brought forward, not re-presented.
fn show_request_action(requested: bool, visible: bool) -> ShowRequestAction {
    if !requested {
        ShowRequestAction::None
    } else if visible {
        ShowRequestAction::Raise
    } else {
        ShowRequestAction::Present
    }
}

/// The store handle ([`HistoryShared`]) and its per-tick token memo
/// ([`ProjectionCache`]) travel everywhere together — bundled into one
/// parameter so `refresh_model`/`refresh_model_from` stay under clippy's
/// argument-count ceiling instead of growing an eighth unrelated-looking
/// slot for a cache the store handle already implies.
#[derive(Clone, Copy)]
struct Projection<'a> {
    hist: &'a HistoryShared,
    cache: &'a ProjectionCache,
}

/// `readings()`'s own list for this tick, plus whether every currently
/// enabled plugin already has an entry in the cache that list was built
/// from — the two pieces [`header_status`] needs, bundled the same way
/// [`Projection`] bundles the history handle and its cache, for the same
/// reason: `refresh_model_from` is already at clippy's argument-count
/// ceiling, so this replaces the bare slice it used to take rather than
/// growing an eighth slot.
#[derive(Clone, Copy)]
struct ReadingsPass<'a> {
    current: &'a [ProviderReading],
    /// See [`every_enabled_plugin_has_reported`]'s own doc.
    reported: bool,
}

/// Rebuild the provider list from the cache. Two nested reconciles keep the UI
/// stable across the one-second tick:
///   * the outer list reuses each `ProviderData` slot in place (`set_row_data`
///     by index) whenever the provider count is unchanged, so a provider
///     appearing/disappearing doesn't churn its neighbours' cards;
///   * the inner `WindowData` list is reused *by `Rc` identity* (see
///     [`reconcile_window_model`]) whenever a provider's row is structurally
///     stable — same reading id and window count. Because Slint's repeater
///     detects a model change by the `ModelRc`'s pointer, handing back the
///     same inner `Rc` keeps the `for w in data.windows` `ConsoleRow`s alive:
///     the bar `pct` glides and its hover tooltip survives, instead of the
///     repeater re-creating every row (and snapping/flickering) each second.
fn refresh_model(
    app: &AppWindow,
    model: &Providers,
    plugins: &[PluginManifest],
    cache: &PluginCache,
    window_models: &WindowModels,
    balance_models: &BalanceModels,
    proj: Projection<'_>,
) {
    let readings = readings(plugins, &cache.borrow());
    let reported = every_enabled_plugin_has_reported(plugins, &cache.borrow(), plugin_enabled);
    refresh_model_from(
        app,
        model,
        plugins,
        ReadingsPass {
            current: &readings,
            reported,
        },
        window_models,
        balance_models,
        proj,
    );
}

/// [`refresh_model`]'s body, taking readings already built rather than
/// building its own. `tick_timer`'s one-second callback computes
/// `readings()` once and reuses it here, in `sync_tray_indicator_from`, and
/// in its own ping loop — calling through here instead of `refresh_model` is
/// what keeps that computation to once per tick instead of three times.
fn refresh_model_from(
    app: &AppWindow,
    model: &Providers,
    plugins: &[PluginManifest],
    pass: ReadingsPass<'_>,
    window_models: &WindowModels,
    balance_models: &BalanceModels,
    proj: Projection<'_>,
) {
    let readings = pass.current;
    let now = now_unix();

    let mut win_models = window_models.borrow_mut();
    let mut bal_models = balance_models.borrow_mut();
    let mut has_current_actual = false;
    let mut has_stale_actual = false;
    let list: Vec<ProviderData> = readings
        .iter()
        .map(|r| {
            let m = owning_manifest(plugins, &r.id);
            let freshness = reading_freshness(m, r, now);
            let has_actual_figures = reading_has_actual_figures(r);
            if r.error.is_none() && has_actual_figures {
                if freshness.is_current() {
                    has_current_actual = true;
                } else if freshness.is_stale() {
                    has_stale_actual = true;
                }
            }
            // Only a live reading carries window/balance rows; an errored one
            // shows its message instead, with no (and no persisted) row
            // model of either kind.
            let (windows, balances) = match &r.error {
                None => {
                    // `seen_window_for` with the manifest just resolved one
                    // line up — looking up by reading id instead would rerun
                    // `owning_manifest` for every window this row asks about.
                    let rows = window_rows(
                        m,
                        r,
                        now,
                        &|key| m.and_then(|m| seen_window_for(m, &r.id, key)),
                        &|w, used| {
                            freshness.sampled_at().and_then(|sampled_at| {
                                m.map(|mm| mm.id.as_str()).and_then(|p| {
                                    quota_projection(
                                        proj.hist, proj.cache, p, w, used, sampled_at, now,
                                    )
                                })
                            })
                        },
                    );
                    let windows = reconcile_window_model(&mut win_models, &r.id, rows);
                    let brows = balance_rows(r, now);
                    let balances = reconcile_balance_model(&mut bal_models, &r.id, brows);
                    (windows, balances)
                }
                Some(_) => (ModelRc::default(), ModelRc::default()),
            };
            let mut d = provider_data_from_reading(r, windows, balances, freshness);
            // "quota only" badge (design §6-B): the manifest carries no
            // `[history]` section, so Activity's totals never include this
            // provider — the card's coverage note says as much; the badge
            // says it at the row. A build without the feature has no Activity
            // card to contradict, so it shows no badge either.
            d.quota_only = quota_only_badge(plugins, &r.id);
            d
        })
        .collect();

    // Drop row models for providers no longer visible, so opt-in surfaces
    // coming and going can't grow either map without bound.
    let live: HashSet<&str> = readings.iter().map(|r| r.id.as_str()).collect();
    win_models.retain(|id, _| live.contains(id.as_str()));
    bal_models.retain(|id, _| live.contains(id.as_str()));
    drop(win_models);
    drop(bal_models);

    if model.row_count() != list.len() {
        model.set_vec(list);
    } else {
        for (i, pd) in list.into_iter().enumerate() {
            model.set_row_data(i, pd);
        }
    }

    let (updated, updated_live) = header_status(
        has_current_actual,
        has_stale_actual,
        !readings.is_empty(),
        pass.reported,
    );
    app.set_updated(ss(updated));
    app.set_updated_live(updated_live);
}

/// Return a `ModelRc` for one provider's window rows, reusing the persisted
/// inner `VecModel` (updating each row in place) when it is structurally
/// unchanged — same count under the same reading id — and building a fresh one
/// otherwise. Preserving the inner `Rc`'s identity across ticks is what stops
/// the Slint window repeater from re-creating its rows (see [`refresh_model`]).
fn reconcile_window_model(
    models: &mut HashMap<String, WindowModel>,
    id: &str,
    rows: Vec<(String, WindowData)>,
) -> ModelRc<WindowData> {
    let (keys, data): (Vec<String>, Vec<WindowData>) = rows.into_iter().unzip();
    if let Some(existing) = models.get(id) {
        // Reuse in place only when the whole identity *sequence* is unchanged;
        // any difference rebuilds. Be precise about what that is and is not: it
        // is not per-key matching, so a reordering or a partial change rebuilds
        // the model rather than moving rows around inside it. What it buys is
        // the guarantee that a row is only ever overwritten by the same window.
        //
        // Equal counts was the old test, and it is a different question: the
        // set of rows is variable, so one window appearing as another vanishes
        // keeps the count and shifts every later index — and each row is then
        // overwritten in place with a different window's figures under the
        // caption it already had. A deterministic sort does not fix that; it
        // makes the order predictable, not the indices stable.
        if existing.keys == keys {
            for (i, wd) in data.into_iter().enumerate() {
                existing.model.set_row_data(i, wd);
            }
            return ModelRc::from(existing.model.clone());
        }
    }
    let fresh = Rc::new(VecModel::from(data));
    models.insert(
        id.to_string(),
        WindowModel {
            model: fresh.clone(),
            keys,
        },
    );
    ModelRc::from(fresh)
}

/// [`reconcile_window_model`], for balance rows: reuses the persisted inner
/// `VecModel` in place when the row identities are unchanged, rebuilds
/// otherwise, and for the same reason (equal counts is not equal
/// identities — see that function's own comment for the failure this
/// guards against). Kept as a straight mirror rather than a shared generic
/// helper: window rows already carry hysteresis a balance row does not (see
/// [`balance_rows`]), so the two are one behavioural change away from
/// diverging, and a shared helper would only have to be pulled back apart
/// the day that happens.
fn reconcile_balance_model(
    models: &mut HashMap<String, BalanceModel>,
    id: &str,
    rows: Vec<(String, BalanceData)>,
) -> ModelRc<BalanceData> {
    let (keys, data): (Vec<String>, Vec<BalanceData>) = rows.into_iter().unzip();
    if let Some(existing) = models.get(id) {
        if existing.keys == keys {
            for (i, bd) in data.into_iter().enumerate() {
                existing.model.set_row_data(i, bd);
            }
            return ModelRc::from(existing.model.clone());
        }
    }
    let fresh = Rc::new(VecModel::from(data));
    models.insert(
        id.to_string(),
        BalanceModel {
            model: fresh.clone(),
            keys,
        },
    );
    ModelRc::from(fresh)
}

/// Whether every currently enabled plugin already has an entry in `cache` —
/// not whether it produced a *visible* reading, only whether a fetch for it
/// has landed at all. `readings()` drops a "no credentials found" reading so
/// completely that an empty `readings()` list means either "nothing fetched
/// yet" or "every signed-in provider is actually signed out" identically;
/// this is what [`header_status`] uses to tell the two apart. `enabled` is
/// injected the same way [`readings_with`]'s own resolvers are, so a test
/// can drive it without touching real config.
fn every_enabled_plugin_has_reported(
    plugins: &[PluginManifest],
    cache: &HashMap<String, Vec<ProviderReading>>,
    enabled: impl Fn(&PluginManifest) -> bool,
) -> bool {
    plugins
        .iter()
        .filter(|m| enabled(m))
        .all(|m| cache.contains_key(&m.id))
}

/// The header's own words for what `readings()` came back with this tick.
/// `all_enabled_have_reported` is the answer `has_provider_reading` alone
/// cannot give: that one is `false` both when nothing has been fetched yet
/// and when every provider fetched came back signed-out (`readings()` drops
/// a "no credentials" reading before either ever reaches here), and those
/// two states need different words — "reading…" is a promise something is
/// still coming, which a settled, empty install never had coming at all.
fn header_status(
    has_current_provider: bool,
    has_stale_provider: bool,
    has_provider_reading: bool,
    all_enabled_have_reported: bool,
) -> (&'static str, bool) {
    if has_current_provider {
        ("LIVE", true)
    } else if has_stale_provider {
        ("STALE", false)
    } else if has_provider_reading || all_enabled_have_reported {
        ("no data", false)
    } else {
        ("reading…", false)
    }
}

/// A reading's display-time truth: current enough to call LIVE, known to be
/// old, or carrying figures whose source time cannot be trusted.  This stays
/// separate from [`tickover::model::ReadingObservation`]: the model stores the source fact;
/// this UI policy combines it with the manifest's fetch cadence and the
/// render clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadingFreshness {
    Current { sampled_at: u64 },
    StaleKnown { age_secs: u64 },
    Unknown,
}

impl ReadingFreshness {
    /// A projection may only use a source time that is still current.  In
    /// particular, this makes stale and time-unknown rows retain their last
    /// measured bars without drawing a forecast from them.
    fn sampled_at(self) -> Option<u64> {
        match self {
            Self::Current { sampled_at } => Some(sampled_at),
            Self::StaleKnown { .. } | Self::Unknown => None,
        }
    }

    fn is_current(self) -> bool {
        self.sampled_at().is_some()
    }

    fn label(self) -> String {
        match self {
            Self::Current { .. } => String::new(),
            Self::StaleKnown { age_secs } => {
                format!("Stale · {}", format_observation_age(age_secs))
            }
            Self::Unknown => "Age unavailable".to_string(),
        }
    }

    fn is_stale(self) -> bool {
        matches!(self, Self::StaleKnown { .. })
    }
}

/// The log-file engine is event-driven: a quiet session can be completely
/// normal, so its cadence has a fifteen-minute floor. HTTP readings instead
/// use their manifest's explicit polling cadence without inventing a floor.
const LOGFILE_STALE_FLOOR_SECS: u64 = 15 * 60;

/// Whether this reading carries a quota fact the user can act on. An empty
/// successful response is deliberately not one: it must not make the header
/// live merely because the transport parsed.
fn reading_has_actual_figures(reading: &ProviderReading) -> bool {
    reading.windows.iter().any(|w| w.used_percent.is_some())
        || reading.balances.iter().any(|b| b.is_stated())
}

/// A response with every stated quota window already past its reset boundary
/// is not a usable current rollout. Balances are independent current facts,
/// so the presence of one prevents this window-only rule from hiding it.
fn only_expired_window_figures(reading: &ProviderReading, now: u64) -> bool {
    if reading.balances.iter().any(|b| b.is_stated()) {
        return false;
    }

    let mut any = false;
    for window in reading.windows.iter().filter(|w| w.used_percent.is_some()) {
        any = true;
        let Some(reset_at) = window.resets_at else {
            return false;
        };
        if reset_at > now {
            return false;
        }
    }
    any
}

/// Apply the engine-specific freshness policy to a source observation. A
/// failed reading is not resurrected here; HTTP throttling marks the retained
/// clone with `held_after_failure`, which makes that last-known value stale
/// immediately without changing retry or authentication behavior.
fn reading_freshness(
    manifest: Option<&PluginManifest>,
    reading: &ProviderReading,
    now: u64,
) -> ReadingFreshness {
    if reading.error.is_some() || now == 0 {
        return ReadingFreshness::Unknown;
    }
    let (Some(manifest), Some(observation)) = (manifest, reading.observation) else {
        return ReadingFreshness::Unknown;
    };
    if observation.sampled_at > now {
        return ReadingFreshness::Unknown;
    }

    let age_secs = now - observation.sampled_at;
    let cadence = manifest.refresh_secs.saturating_mul(2);
    let stale_after = match manifest.engine {
        EngineKind::HttpApi => cadence,
        EngineKind::LogFile => cadence.max(LOGFILE_STALE_FLOOR_SECS),
    };
    if observation.held_after_failure
        || age_secs > stale_after
        || only_expired_window_figures(reading, now)
    {
        ReadingFreshness::StaleKnown { age_secs }
    } else {
        ReadingFreshness::Current {
            sampled_at: observation.sampled_at,
        }
    }
}

/// Compact source age for the provider header. It deliberately has no
/// seconds: source timestamps establish whether a row is safe to call live,
/// not a live countdown that deserves false precision.
fn format_observation_age(age_secs: u64) -> String {
    if age_secs < 60 {
        return "<1m".to_string();
    }
    let days = age_secs / 86_400;
    let hours = age_secs % 86_400 / 3_600;
    let minutes = age_secs % 3_600 / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

/// The account label as it should appear on screen.
///
/// `TICKOVER_DEMO_ACCOUNT` replaces it, so documentation screenshots can be
/// taken without publishing whichever address the machine happens to be logged
/// in as. It only rewrites the label: the reading itself, and the token it was
/// resolved from, are untouched.
fn display_account(account: &str) -> String {
    // Resolved once per process, not once per provider per tick: a
    // screenshot stand's environment cannot change while it runs, and
    // `refresh_model`'s `.map` over every reading calls this once per
    // provider every time it runs, `std::env::var` lock and allocation
    // included.
    static DEMO_ACCOUNT: OnceLock<Option<String>> = OnceLock::new();
    let demo = DEMO_ACCOUNT.get_or_init(|| {
        std::env::var("TICKOVER_DEMO_ACCOUNT")
            .ok()
            .filter(|s| !s.is_empty())
    });
    display_account_with(demo.as_deref(), account)
}

/// The rule itself, split out from the `OnceLock` that caches which
/// environment answered it: once that lock has resolved for a process, no
/// later `std::env::set_var`/`remove_var` can make [`display_account`]
/// re-ask, which would make a test asserting "no override" order-dependent
/// on every other test in this module that ever calls it — this half has no
/// such memory, so it is what the rule is actually tested against.
fn display_account_with(demo: Option<&str>, account: &str) -> String {
    match demo {
        Some(demo) if !account.is_empty() => demo.to_string(),
        _ => account.to_string(),
    }
}

/// Build the Slint-side `ProviderData` for one reading. The `windows` model is
/// supplied by the caller ([`refresh_model`]), which reuses a persisted inner
/// model across ticks when the row is structurally stable — an errored reading
/// gets an empty model and shows its message instead of window rows.
fn provider_data_from_reading(
    reading: &ProviderReading,
    windows: ModelRc<WindowData>,
    balances: ModelRc<BalanceData>,
    freshness: ReadingFreshness,
) -> ProviderData {
    let name = ss(&reading.name);
    let tag = ss(reading.tag.as_deref().unwrap_or_default());
    let account = ss(display_account(
        reading.account.as_deref().unwrap_or_default(),
    ));
    let notice = reading
        .quota_status
        .as_ref()
        .map(quota_notice)
        .unwrap_or_default();
    // A balance row is exactly as much "usage reported" as a window row is —
    // Copilot never reports a window at all, so a section gated on `windows`
    // alone would show "no usage reported yet" over its own stated balance
    // forever. Both counts feed the same guard.
    let nothing_to_draw = windows.row_count() == 0 && balances.row_count() == 0;
    let has_actual_figures = reading_has_actual_figures(reading);
    let live = reading.error.is_none() && has_actual_figures && freshness.is_current();
    let stale = reading.error.is_none() && has_actual_figures && freshness.is_stale();
    let freshness_label =
        if reading.error.is_none() && has_actual_figures && !freshness.is_current() {
            ss(freshness.label())
        } else {
            ss("")
        };
    match &reading.error {
        // Windows the provider reported no percentage for are filtered out
        // before they reach the model, so an account can arrive live and yet
        // have nothing to draw. Say so: a header with empty space under it
        // reads as a rendering fault, and is indistinguishable from a provider
        // that declares no quota windows at all.
        //
        // Unless the provider said something about the quota itself, which it
        // can do while reporting no window at all — a blocked account with
        // nothing running is exactly that shape. "No usage reported yet" would
        // then be the friendliest possible way of hiding a refusal.
        // A refusal is drawn as a refusal even with nothing under it. Routing
        // it through `message` put it in the same faint grey as "no usage
        // reported yet" — the sentence it replaced — so the one state the
        // quota status exists to surface arrived looking like the calmest
        // thing on the panel. It goes through `notice`, which is drawn in the
        // colour the bars keep for ≥ 90%.
        None if nothing_to_draw && !notice.is_empty() => ProviderData {
            name,
            tag,
            account,
            live,
            stale,
            freshness: freshness_label,
            status: ProviderStatus::Rows,
            windows,
            balances,
            notice: ss(&notice),
            ..Default::default()
        },
        None if nothing_to_draw => ProviderData {
            name,
            tag,
            account,
            live,
            stale,
            freshness: freshness_label,
            status: ProviderStatus::Message,
            message: ss("No quota figures returned"),
            ..Default::default()
        },
        None => ProviderData {
            name,
            tag,
            account,
            live,
            stale,
            freshness: freshness_label,
            status: ProviderStatus::Rows,
            windows,
            balances,
            notice: ss(&notice),
            ..Default::default()
        },
        // `error` is not this app's own text in general — a manifest's
        // `reject-when` message, a keychain `service` name, or a
        // `no_credentials_message` all reach it verbatim from the manifest
        // that declared them, the same class of untrusted string
        // `sanitize_provider_text` exists to strip control/bidi characters
        // and cap the length of before anything draws it.
        Some(msg) => ProviderData {
            name,
            tag,
            account,
            status: ProviderStatus::Message,
            message: ss(tickover::plugin::sanitize_provider_text(msg)),
            ..Default::default()
        },
    }
}

/// The one line a quota's own status is worth on the panel, or empty when the
/// provider is not refusing anything.
///
/// Only a refusal is drawn. A provider stating `allowed = true` is stating the
/// ordinary case, and a line saying so on every account, forever, would train
/// the eye to skip the place the real message appears in.
///
/// `reached_type` is printed as the provider's own word rather than mapped onto
/// a vocabulary of ours. An unfamiliar value is shown as it arrived: neutral
/// and visible, never silently dropped, because a word we do not recognise is
/// the first sign the server's vocabulary has moved.
fn quota_notice(status: &tickover::model::QuotaStatus) -> String {
    if !status.is_blocked() {
        return String::new();
    }
    // Two sentences, because the provider says two different things and only
    // one of them is "you have run out". `allowed = false` without
    // `limit_reached` is an account that may not spend for some other reason
    // — suspended, unpaid, out of region — and printing "limit reached" over
    // it would be this app inventing a sentence nobody spoke, which is the
    // failure `parse_quota` and `is_stated` are both built to avoid.
    //
    // Asked of the model rather than worked out again here: this is the same
    // question `is_blocked` answers, and stating it twice is how the two come
    // to disagree.
    match (status.limit_was_reached(), status.reached_type.as_deref()) {
        (true, Some(kind)) => format!("limit reached · {kind}"),
        (true, None) => "limit reached".to_string(),
        (false, _) => "the provider is refusing this account".to_string(),
    }
}

/// What a quota window is called on screen.
///
/// Short uppercase duration chips (`"5H"`, `"WK"`, `"D1"`) are expanded from
/// the window's period (`"5-hour limit"`, `"Weekly limit"`); longer or mixed-
/// case captions (`"Gemini · 5-hour"`, `"Credits used"`) already name what the
/// limit applies to and stay verbatim.
fn is_duration_chip(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 4
        && label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// The manifest's own label is often a chip meant for the menu-bar pill — "5H",
/// "WK" — and reading it in the panel costs a beat of translation every time.
/// The window's declared length says the same thing in words, so expand short
/// chips from the duration when it lands on a duration with a name, and keep
/// descriptive captions (or unrecognized durations) as written. Derived from
/// the length rather than the role, since a plugin is free to declare a primary
/// window that isn't five hours long.
fn window_title(w: &Window) -> String {
    window_title_of(&w.label, w.role, w.period_minutes)
}

/// [`window_title`] over the parts, so a row for a window the provider is not
/// currently reporting is named by exactly the same rule as the live one it
/// replaces — a window that changed its caption as it emptied would read as a
/// different window.
fn window_title_of(label: &str, role: Role, period_minutes: Option<u64>) -> String {
    // A quota that is not the subscription, or any descriptive manifest
    // caption that already names what it limits, keeps its own label rather
    // than collapsing into a generic duration phrase.
    if role == Role::Extra || !is_duration_chip(label) {
        return label.to_string();
    }
    match period_minutes {
        Some(10_080) => "Weekly limit".to_string(),
        Some(1_440) => "Daily limit".to_string(),
        Some(m) if m > 0 && m % 60 == 0 => format!("{}-hour limit", m / 60),
        Some(m) if m > 0 && m < 60 => format!("{m}-minute limit"),
        _ => format!("{label} limit"),
    }
}

/// How many of a window's own periods it stays on screen after the provider
/// stops reporting it.
///
/// The registry entry itself never expires — the auto-ping projects the next
/// boundary from it a period at a time, and dropping the entry would take that
/// retry with it (the failure `a870bae` fixed). This is the *panel's* rule, and
/// it is a different question: a stale row is a limit the user believes they
/// have, while a stale boundary costs an unattended `hello` the user opted into.
/// So one remembered fact, two decisions — the point of a single registry is
/// that they cannot disagree about whether the window was ever seen, not that
/// they must act alike once it is gone.
///
/// Be precise about what the ping's side of that costs, because it is not
/// nothing: for an account whose plan has genuinely dropped the window, the
/// projection keeps coming due **once per period, indefinitely**, long after
/// this rule has taken the row off the panel. That is the existing behaviour of
/// the projection rather than something added here — and the alternative it
/// replaced was a ping that stopped forever after one failure — but the
/// asymmetry is deliberate and should be revisited alongside the ping's own
/// pacing, not silently here.
///
/// Two periods is the slack for the case this is all for: a window that empties
/// and stays empty because nobody used it. Past that the likelier explanation
/// is that the plan no longer has this window at all, and a row for a limit
/// that no longer exists is worse than no row.
const SEEN_WINDOW_TTL_PERIODS: u64 = 2;

/// A cap on the *total* TTL — `seen_window_ttl_secs` is
/// `min(2 × period, max(period, SEEN_WINDOW_TTL_CAP_SECS))` — because two
/// periods scales with the window and the confidence behind it does not. Two
/// periods of a *weekly* window is a fortnight: an account that loses its
/// weekly allowance would be shown "Weekly limit — not started" for two
/// weeks, which is the failure the TTL exists to bound, at the longest
/// possible duration.
///
/// Never a cap on the window itself — see [`seen_window_ttl_secs`], which
/// never cuts before one full period: `max(period, CAP)` guarantees that,
/// whatever `CAP` is, so a period longer than three days (weekly, say) is
/// left at exactly one period rather than being pulled down to three days.
/// The three-day figure only ever bites the plain-two-periods answer for a
/// window whose period is longer than half of it — the flat three days is
/// what a plain `min` would have taken off a weekly row, and taking it would
/// have deleted the row four days *inside* a window whose boundary and length
/// the provider itself gave us: while `now < at + period`, an empty window
/// explains the silence completely and there is nothing stale to bound.
const SEEN_WINDOW_TTL_CAP_SECS: u64 = 3 * 24 * 3600;

/// How long a remembered window stays on screen after the provider goes quiet:
/// its own length first — during which "not started" is simply true if nothing
/// was spent — and then up to one more period of benefit of the doubt, capped.
///
/// Below 36 hours the cap cannot bite, so every window this feature was written
/// for keeps the plain two periods (a 5-hour window: ten hours). A weekly window
/// gets one week rather than two.
fn seen_window_ttl_secs(period_minutes: u64) -> u64 {
    let period = period_minutes.saturating_mul(60);
    period
        .saturating_mul(SEEN_WINDOW_TTL_PERIODS)
        .min(period.max(SEEN_WINDOW_TTL_CAP_SECS))
}

/// The rows one provider's panel section shows: the windows it reported, plus
/// the ones it has stopped reporting since we last saw them.
///
/// `seen` answers what the registry knows about this reading's window under
/// a given window key ([`seen_window_for`] in production) — passed in so the
/// decision below is testable without a config file, and so the panel and the
/// auto-ping demonstrably read the same fact.
///
/// A row is added only when all of it holds:
/// * **the reading is not in error.** A provider we could not read has said
///   nothing about its quota, and "not started" is a claim about usage. The
///   caller draws the message instead of rows for such a reading, so this is
///   today unreachable from there — it is here anyway, because the same
///   reasoning is written into `seen_records` and a rule that lives in only one
///   of the two halves is the shape of this project's last latent hole;
/// * the manifest declares the window, and it is not `Extra` (never
///   remembered — see [`seen_remembers_role`]);
/// * **the reading carries no window under that key at all** — asked of
///   `r.windows` and not of the rows built below, which are the windows that
///   also had a percentage to draw. A window reported *without* a usable figure
///   is still a window the provider reported, and calling it "not started"
///   would be a claim about usage made from a response that stated none. Only
///   an absent window is absent;
/// * the provider stated the window at some point, *and* said how long it was
///   — without a length there is no TTL to apply, and a row that can never
///   expire is worse than one that never appears;
/// * the window it stated has ended (`now >= at`) and less than
///   [`SEEN_WINDOW_TTL_PERIODS`] of it have passed since. Before its end, the
///   provider going quiet says nothing about the *next* window, and "not
///   started" over a window that was being spent would be a lie.
fn window_rows(
    m: Option<&PluginManifest>,
    r: &ProviderReading,
    now: u64,
    seen: &dyn Fn(&str) -> Option<config::SeenWindow>,
    // Per-window projection hatch — a straight-line pace of the window's own
    // percentage (`quota_pace`), with a burn figure added to the caption only
    // when local history has counted tokens for it. `None` answers draw no
    // hatch at all. Tests pass `NO_PROJ`; production passes a closure over
    // the shared snapshot.
    proj: &ProjectionFn<'_>,
) -> Vec<(String, WindowData)> {
    // A window the provider reported no percentage for is left out rather than
    // drawn as an empty bar over "no data": it occupies a block's worth of
    // height to say nothing, and the reader has to check it every time to
    // confirm that. A provider whose windows are all like that still shows its
    // header, so the account itself doesn't vanish.
    let mut rows: Vec<(Role, String, WindowData)> = r
        .windows
        .iter()
        .filter_map(|w| {
            w.used_percent.map(|used| {
                (
                    w.role,
                    w.key.clone(),
                    window_data(now, w, used, proj(w, used)),
                )
            })
        })
        .collect();
    // Stable, and the reason the `slot` search below is allowed to assume
    // `rows` is already role-ordered: `r.windows` carries whatever order the
    // reading arrived in, which every shipped manifest happens to declare as
    // primary → secondary → extra, but nothing validates that — a
    // third-party manifest declaring `extra` first would otherwise draw it
    // first too.
    rows.sort_by_key(|(role, _, _)| role_rank(*role));
    if let Some(m) = m.filter(|_| r.error.is_none()) {
        for (index, declared) in m.windows.iter().enumerate() {
            let role = tickover::plugin::map_role(declared.role);
            let key = tickover::plugin::window_key(declared, index);
            // Per *key*, not per role: a manifest may declare two `secondary`
            // windows, and one of them still reporting must not suppress the
            // quiet row the other is owed. `==` is exact here because every
            // reachable `w.key` is `<entry>:` — `<entry>:<element>` keys
            // exist only on `for_each` windows, which the validator forces
            // onto `extra`, and extras never reach this check.
            if !seen_remembers_role(role) || r.windows.iter().any(|w| w.key == key) {
                continue;
            }
            let Some((at, period_minutes)) = seen(&key).and_then(|s| {
                s.period_minutes
                    .filter(|mins| *mins > 0)
                    .map(|mins| (s.at, mins))
            }) else {
                continue;
            };
            if now < at || now >= at.saturating_add(seen_window_ttl_secs(period_minutes)) {
                continue;
            }
            // Ordered by role, and by scanning the rows built so far rather
            // than the reading's own: two windows that both went quiet are
            // inserted one after the other, and the second must land after the
            // first rather than at the same index.
            let slot = rows
                .iter()
                .position(|(have, _, _)| role_rank(*have) > role_rank(role))
                .unwrap_or(rows.len());
            rows.insert(
                slot,
                (
                    role,
                    // The same key the window itself would carry, so a window
                    // going quiet and coming back is one row throughout rather
                    // than a rebuild — and so the reconciler can tell the two
                    // quiet rows of one provider apart.
                    key,
                    not_started_row(&declared.label, role, period_minutes),
                ),
            );
        }
    }
    rows.into_iter().map(|(_, key, wd)| (key, wd)).collect()
}

/// Row order within a provider: the subscription's short window, then its long
/// one, then everything that is neither. [`window_rows`] sorts the live rows
/// by this rather than leaving them in whatever order the reading happened
/// to arrive in, because a row that moves as its neighbour empties reads as a
/// different limit.
fn role_rank(role: Role) -> u8 {
    match role {
        Role::Primary => 0,
        Role::Secondary => 1,
        Role::Extra => 2,
    }
}

/// The row for a window the provider has stopped reporting. Deliberately a
/// `WindowData` and never a `Window`: a synthesized `Window { used_percent:
/// Some(0.0) }` would be picked up by `primary_window()` — feeding the auto-ping
/// a window the provider never reported — and printed by the menu bar as a `0`
/// where it currently shows nothing. This row exists only on the panel, which
/// is the only surface with room to say what it means.
fn not_started_row(label: &str, role: Role, period_minutes: u64) -> WindowData {
    WindowData {
        label: ss(window_title_of(label, role, Some(period_minutes))),
        // Nothing has been spent, and the row draws no bar — but a stray
        // percentage would still reach the reconciler, so it says zero rather
        // than whatever the row it replaced was showing.
        pct: 0.0,
        not_started: true,
        // No countdown: the window has not begun, so there is no reset to
        // count to. The clock the provider will state once it does is not ours
        // to guess.
        reset_rel: ss(""),
        reset_rel_kind: ResetRelKind::Unknown,
        reset_at: ss(""),
        tooltip: ss(""),
        proj_pct: 0.0,
        proj_tone: 1,
        burn_line: ss(""),
    }
}

/// `proj_cache`'s memoized token sum for `key` — a miss runs `fetch` and
/// remembers the answer, a hit skips the store entirely. `fetch` is called
/// with nothing borrowed: it reaches into the history store, and holding
/// `proj_cache` borrowed across that would panic the moment anything asked
/// this same cache again before `fetch` returned (nothing does today, but
/// the point is to be safe by construction rather than by that accident).
#[cfg(feature = "history")]
fn cached_window_tokens(
    proj_cache: &ProjectionCache,
    key: (String, u64),
    fetch: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    if let Some(&hit) = proj_cache.borrow().get(&key) {
        return hit;
    }
    let tokens = fetch();
    proj_cache.borrow_mut().insert(key, tokens);
    tokens
}

/// A window's start from what it currently states — `resets_at - period` —
/// not [`window_start`], which also projects one forward once the provider
/// has stopped reporting the window at all: this is asked only of a window
/// that is still stating both of its own bounds, and answers `None` rather
/// than guess when either is missing or the subtraction would wrap.
fn window_hatch_start(w: &Window) -> Option<u64> {
    w.resets_at?.checked_sub(w.period_minutes?.checked_mul(60)?)
}

/// The quota-projection hatch's time-linear half: a straight-line pace of
/// the percentage already used, needing nothing from local history at all.
/// A reading's own numbers already say everything this draws — spending
/// bought `used` percent for however many tokens it took, so the same rate
/// run at `tokens / elapsed` per hour over the hours left buys `used +
/// (tokens / elapsed) * left * (used / tokens)` more; the token count
/// cancels out of its own derivation, and this function never asks a caller
/// for one. What is left is `used * period / elapsed`.
///
/// `sampled_at` is deliberately separate from `now`: it establishes the
/// elapsed time that bought the reported percentage, while `now` tells the
/// caption how long remains to an already-estimated cap. A cached observation
/// must therefore not make the hatch drift toward the end of its window every
/// time the one-second UI timer redraws.
///
/// `None` before the window opens, once it has actually reset, when `used` is
/// non-finite or not yet positive, or before the *sampled* elapsed time clears
/// the floor below — a pace read off the first few minutes of a five-hour
/// window is noise wearing a percentage sign, not a projection. The floor is
/// `max(10 minutes, period / 10)` because both have to hold before the pace
/// means anything: the window must have run for a flat ten minutes *and* for a
/// tenth of its own length, and the larger of the two is the threshold that
/// actually decides when both are true. A zero-percent baseline stays hidden:
/// even for a known active window it has no observed spending rate, and this
/// keeps floating reset placeholders from looking like a zero forecast.
///
/// Returns the percentage (clamped to 100, rounded to the whole point a
/// caption ever shows), its tone (1 ok / 2 warn / 3 crit), and — set only
/// once the pace crosses 100 *before the reset* — when that happens, so the
/// caller can name it without this function formatting a time zone of its
/// own. Landing exactly at reset remains an amber near-cap forecast, never an
/// early-exhaustion claim.
fn quota_pace(w: &Window, used: f64, sampled_at: u64, now: u64) -> Option<(f32, i32, Option<u64>)> {
    let reset = w.resets_at?;
    let start = window_hatch_start(w)?;
    if start >= reset
        || sampled_at > now
        || sampled_at <= start
        || sampled_at >= reset
        || now >= reset
        || !used.is_finite()
        || used <= 0.0
    {
        return None;
    }
    let period = reset - start;
    let elapsed = sampled_at - start;
    if elapsed < 600.max(period / 10) {
        return None;
    }
    let projected = used * period as f64 / elapsed as f64;
    if !projected.is_finite() {
        return None;
    }
    if projected <= 100.0 {
        // Rounded before the tone check and the return, not after: a newly
        // sampled percentage can otherwise nudge the raw value by a fraction
        // of a point and retrigger `QuotaBlock`'s 700ms hatch tween even when
        // the displayed caption would not change. Between samples, elapsed is
        // pinned to `sampled_at` anyway — the whole point of separating it
        // from the repaint clock — but the same display-stability rule applies
        // at the next fresh reading. This matches `used-rounded`: severity
        // follows the displayed value, not a hidden fraction.
        let rounded = projected.round();
        let tone = if rounded >= 90.0 { 2 } else { 1 };
        return Some((rounded as f32, tone, None));
    }
    // Reaching the cap before reset is the crit state. Round the estimated
    // second upward before comparing it: a sub-second f64 artifact below the
    // reset must not become a one-second red early-cap claim. The clamp still
    // protects a large integer losing a few seconds through its conversion.
    let cap_elapsed = elapsed as f64 * 100.0 / used;
    if !cap_elapsed.is_finite() || cap_elapsed.is_sign_negative() {
        return None;
    }
    let caps_at = start.saturating_add(cap_elapsed.ceil() as u64).min(reset);
    if caps_at >= reset {
        return Some((100.0, 2, None));
    }
    Some((100.0, 3, Some(caps_at)))
}

/// A compact, strictly positive interval for a forecast caption. Unlike the
/// live reset countdown it deliberately omits seconds: the source is a
/// straight-line estimate, so false second-level precision would make it read
/// more certain than it is.
fn format_forecast_duration(secs: u64) -> String {
    if secs < 60 {
        return "<1m".to_string();
    }
    let days = secs / 86_400;
    let hours = secs % 86_400 / 3_600;
    let minutes = secs % 3_600 / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

/// The hatch caption, composed the same way whichever cfg variant of
/// [`quota_projection`] is asking. It always names the forecast's status:
/// "On pace"/"Near cap" at reset or an explicitly estimated early empty
/// point. A passed estimated point never says the provider has already
/// exhausted the quota — the latest reported usage may still be below 100%.
fn quota_caption(
    pct: f32,
    caps_at: Option<u64>,
    reset: u64,
    now: u64,
    burn: Option<&str>,
) -> String {
    let forecast = match caps_at.filter(|caps_at| *caps_at < reset) {
        Some(caps_at) if caps_at > now => format!(
            "Est. empty in {} · {} before reset",
            format_forecast_duration(caps_at - now),
            format_forecast_duration(reset - caps_at)
        ),
        Some(_) => "Estimate passed · refresh to update".to_string(),
        None => {
            let status = if pct >= 90.0 { "Near cap" } else { "On pace" };
            format!("{status} · ~{pct:.0}% at reset")
        }
    };
    match burn {
        Some(burn) => format!("burn {burn}/h · {forecast}"),
        None => forecast,
    }
}

/// The quota-projection hatch: [`quota_pace`]'s percentage and tone, plus a
/// burn figure in the caption whenever local history has counted tokens for
/// this window — never for an `Extra` window, whose tokens are the
/// provider's account-wide spend rather than that one model's own. Drawing
/// the hatch itself needs no history at all — the `not(feature = "history")`
/// variant below draws the identical percentage and tone from the same
/// [`quota_pace`] — only the caption's token half depends on the feature.
#[cfg(feature = "history")]
fn quota_projection(
    hist: &HistoryShared,
    proj_cache: &ProjectionCache,
    provider: &str,
    w: &Window,
    used: f64,
    sampled_at: u64,
    now: u64,
) -> Option<(f32, i32, String)> {
    let (pct, tone, caps_at) = quota_pace(w, used, sampled_at, now)?;
    // Looked up for every valid forecast: it gives the local-history variant
    // useful context without changing its hatch or status. The memo stays warm
    // for whatever else asks about this exact (provider, start) later in the
    // same tick — the HTML report's own burn figure, for one, which would
    // otherwise scan the store a second time for a window this lookup touched.
    let burn = if w.role != Role::Extra {
        window_hatch_start(w).and_then(|start| {
            // The store-touching half, asked once per (provider, start) for
            // as long as `proj_cache` isn't cleared — every other window row
            // this tick draws for the same provider and window shares this
            // one lookup. `fetch` runs with nothing borrowed going in, per
            // `cached_window_tokens`'s own doc.
            let tokens = cached_window_tokens(proj_cache, (provider.to_string(), start), || {
                hist.borrow().as_ref().and_then(|store| {
                    tickover::history::query::window_tokens(store, provider, start)
                })
            })?;
            let elapsed_h = sampled_at.saturating_sub(start).max(1) as f64 / 3600.0;
            Some(stats_cli::fmt_tokens(
                (tokens as f64 / elapsed_h).round() as u64
            ))
        })
    } else {
        None
    };
    Some((
        pct,
        tone,
        quota_caption(pct, caps_at, w.resets_at?, now, burn.as_deref()),
    ))
}

#[cfg(not(feature = "history"))]
fn quota_projection(
    _: &HistoryShared,
    _: &ProjectionCache,
    _: &str,
    w: &Window,
    used: f64,
    sampled_at: u64,
    now: u64,
) -> Option<(f32, i32, String)> {
    let (pct, tone, caps_at) = quota_pace(w, used, sampled_at, now)?;
    Some((
        pct,
        tone,
        quota_caption(pct, caps_at, w.resets_at?, now, None),
    ))
}

#[cfg(all(test, not(feature = "history")))]
mod quota_projection_without_history_tests {
    use super::*;

    /// The whole point of splitting `quota_pace` out on its own: with the
    /// `history` feature compiled out, `HistoryShared` and `ProjectionCache`
    /// are both `()` and there is no store to ask, yet the hatch still has
    /// to draw — with the same explicit forecast caption a live build shows
    /// before local history has counted anything for the window.
    #[test]
    fn draws_the_hatch_with_an_explicit_forecast_caption_and_no_store_at_all() {
        let w = Window {
            key: "5H:".into(),
            label: "5H".into(),
            role: Role::Primary,
            used_percent: None,
            resets_at: Some(1_018_000),
            period_minutes: Some(300),
        };
        let (pct, tone, caption) =
            quota_projection(&(), &(), "codex", &w, 2.0, 1_001_800, 1_001_800)
                .expect("the hatch draws with the history feature compiled out entirely");
        assert_eq!(pct, 20.0);
        assert_eq!(tone, 1);
        assert_eq!(caption, "On pace · ~20% at reset");
    }
}

#[cfg(test)]
mod quota_pace_tests {
    use super::*;

    fn primary(resets_at: u64, period_minutes: u64) -> Window {
        Window {
            key: "5H:".into(),
            label: "5H".into(),
            role: Role::Primary,
            used_percent: None,
            resets_at: Some(resets_at),
            period_minutes: Some(period_minutes),
        }
    }

    // A five-hour window: period_secs = 18_000, floor = max(600, 1_800).
    const START: u64 = 1_000_000;
    const PERIOD_MIN: u64 = 300;
    const PERIOD_SECS: u64 = PERIOD_MIN * 60;
    const RESET: u64 = START + PERIOD_SECS;

    #[test]
    fn a_closed_window_never_projects() {
        let w = primary(RESET, PERIOD_MIN);
        assert_eq!(
            quota_pace(&w, 50.0, START - 500, START - 500),
            None,
            "well before start"
        );
        assert_eq!(quota_pace(&w, 50.0, START, START), None, "not open yet");
        assert_eq!(quota_pace(&w, 50.0, RESET, RESET), None, "already reset");
        assert_eq!(
            quota_pace(&w, 50.0, RESET + 10, RESET + 10),
            None,
            "past reset"
        );
    }

    #[test]
    fn below_the_floor_draws_nothing() {
        let w = primary(RESET, PERIOD_MIN);
        // Five minutes into a five-hour window is well under the 1_800s floor.
        assert_eq!(quota_pace(&w, 2.0, START + 300, START + 300), None);
    }

    #[test]
    fn exactly_at_the_floor_projects_the_straight_line() {
        let w = primary(RESET, PERIOD_MIN);
        let now = START + 1_800; // the floor itself, inclusive
        let (pct, tone, caps_at) = quota_pace(&w, 2.0, now, now).expect("the floor itself draws");
        // used * period / elapsed = 2.0 * 18_000 / 1_800 = 20.0 exactly.
        assert_eq!(pct, 20.0);
        assert_eq!(tone, 1);
        assert_eq!(caps_at, None);
    }

    #[test]
    fn a_near_cap_pace_names_its_risk_without_calling_it_early_empty() {
        let w = primary(RESET, PERIOD_MIN);
        let sampled_at = START + 1_800;
        // 9% in one tenth of the window lands at exactly 90% at reset.
        let (pct, tone, caps_at) = quota_pace(&w, 9.0, sampled_at, sampled_at)
            .expect("an open sampled window past the floor projects");
        assert_eq!((pct, tone, caps_at), (90.0, 2, None));
        assert_eq!(
            quota_caption(pct, caps_at, RESET, sampled_at, None),
            "Near cap · ~90% at reset"
        );
    }

    #[test]
    fn a_pace_past_the_cap_names_when_it_happens() {
        let w = primary(RESET, PERIOD_MIN);
        let now = START + 1_800;
        // 15% used at the floor projects to 150%, well past the cap.
        let (pct, tone, caps_at) = quota_pace(&w, 15.0, now, now).expect("well past 100%");
        assert_eq!(pct, 100.0);
        assert_eq!(tone, 3);
        // caps_at = start + elapsed * 100 / used = 1_000_000 + 1_800*100/15.
        assert_eq!(caps_at, Some(1_012_000));
    }

    #[test]
    fn floating_point_equality_at_reset_is_near_cap_not_early_exhaustion() {
        // At this magnitude a u64 no longer round-trips through f64 exactly
        // (the mantissa holds 52 bits): the raw estimate, mathematically
        // equal to the reset here, computes eight seconds past it. `.min
        // (reset)` used to yield a false red "caps" caption. Exact equality
        // belongs to the on-pace side of the decision, even when f64 needs
        // the clamp to get there.
        const PERIOD_MINUTES: u64 = 153_722_867_280_912_930;
        const PERIOD: u64 = PERIOD_MINUTES * 60; // 9_223_372_036_854_775_800
        let w = primary(PERIOD, PERIOD_MINUTES); // start = 0, reset = PERIOD
        let (pct, tone, caps_at) = quota_pace(&w, 50.0, PERIOD / 2, PERIOD / 2)
            .expect("the window remains open at the sample");
        assert_eq!((pct, tone, caps_at), (100.0, 2, None));
    }

    #[test]
    fn integer_minute_boundary_rounds_to_reset_not_an_early_cap() {
        // A real integer-minute period, unlike the previous large-integer
        // regression. Mathematically this is exactly 100% at reset:
        // 10.21 * 90_000 / 9_189 == 100. IEEE f64 instead rounds the
        // projected pace a hair high and the inverse cap time a hair low.
        const PERIOD_MINUTES: u64 = 1_500;
        const PERIOD: u64 = PERIOD_MINUTES * 60;
        const ELAPSED: u64 = 9_189;
        const USED: f64 = 10.21;
        let w = primary(PERIOD, PERIOD_MINUTES); // start = 0, reset = PERIOD
        let projected = USED * PERIOD as f64 / ELAPSED as f64;
        let cap_elapsed = ELAPSED as f64 * 100.0 / USED;
        assert!(projected > 100.0, "the IEEE rounding trigger must be real");
        assert!(
            cap_elapsed > (PERIOD - 1) as f64 && cap_elapsed < PERIOD as f64,
            "the same boundary must be less than one second below reset"
        );

        let (pct, tone, caps_at) =
            quota_pace(&w, USED, ELAPSED, ELAPSED).expect("the window is open and past its floor");
        assert_eq!(
            (pct, tone, caps_at),
            (100.0, 2, None),
            "a sub-second rounding artifact must not become a red early-cap forecast"
        );
    }

    #[test]
    fn used_at_zero_never_projects() {
        let w = primary(RESET, PERIOD_MIN);
        assert_eq!(quota_pace(&w, 0.0, START + 1_800, START + 1_800), None);
    }

    #[test]
    fn frozen_sample_keeps_the_pace_but_counts_down_to_an_early_estimate() {
        let w = primary(RESET, PERIOD_MIN);
        let sampled_at = START + 1_800;
        let early = quota_pace(&w, 15.0, sampled_at, sampled_at)
            .expect("a sample past the floor projects from its own elapsed time");
        assert_eq!(early, (100.0, 3, Some(START + 12_000)));
        assert_eq!(
            quota_caption(early.0, early.2, RESET, sampled_at, None),
            "Est. empty in 2h 50m · 1h 40m before reset"
        );

        let later_now = sampled_at + 12_000;
        assert_eq!(
            quota_pace(&w, 15.0, sampled_at, later_now),
            Some(early),
            "a frozen observation must not make the predicted pace drift"
        );
        assert_eq!(
            quota_caption(early.0, early.2, RESET, later_now, None),
            "Estimate passed · refresh to update",
            "the reported 15% is still an estimate, not proof that the cap was reached"
        );
    }

    #[test]
    fn reaching_the_cap_at_reset_is_near_cap_not_early_exhaustion() {
        let w = primary(RESET, PERIOD_MIN);
        let sampled_at = START + 1_800;
        let (pct, tone, caps_at) = quota_pace(&w, 10.0, sampled_at, sampled_at)
            .expect("exactly 100% at reset is still a valid forecast");
        assert_eq!((pct, tone, caps_at), (100.0, 2, None));
        assert_eq!(
            quota_caption(pct, caps_at, RESET, sampled_at, None),
            "Near cap · ~100% at reset"
        );
    }

    #[test]
    fn invalid_or_closed_samples_never_project() {
        let w = primary(RESET, PERIOD_MIN);
        let sampled_at = START + 1_800;
        for used in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0] {
            assert_eq!(quota_pace(&w, used, sampled_at, sampled_at), None);
        }
        assert_eq!(
            quota_pace(&w, 10.0, sampled_at + 1, sampled_at),
            None,
            "a future observation cannot establish a pace"
        );
        assert_eq!(
            quota_pace(&w, 10.0, sampled_at, RESET),
            None,
            "a new actual window may have begun after the sample"
        );
        assert_eq!(
            quota_pace(&primary(RESET, 0), 10.0, sampled_at, sampled_at),
            None,
            "a zero-length window has no valid bounds"
        );
        let no_reset = Window {
            resets_at: None,
            ..primary(RESET, PERIOD_MIN)
        };
        let no_period = Window {
            period_minutes: None,
            ..primary(RESET, PERIOD_MIN)
        };
        assert_eq!(quota_pace(&no_reset, 10.0, sampled_at, sampled_at), None);
        assert_eq!(quota_pace(&no_period, 10.0, sampled_at, sampled_at), None);
    }
}

#[cfg(all(test, feature = "history"))]
mod quota_projection_tests {
    use super::*;

    fn primary(resets_at: u64, period_minutes: u64) -> Window {
        Window {
            key: "5H:".into(),
            label: "5H".into(),
            role: Role::Primary,
            used_percent: None,
            resets_at: Some(resets_at),
            period_minutes: Some(period_minutes),
        }
    }

    const START: u64 = 1_000_000;
    const PERIOD_MIN: u64 = 300;
    const RESET: u64 = START + PERIOD_MIN * 60;
    const NOW: u64 = START + 1_800; // exactly at the floor

    #[test]
    fn no_history_still_draws_the_hatch_with_an_explicit_forecast_caption() {
        let hist: HistoryShared = Rc::new(RefCell::new(None));
        let cache: ProjectionCache = Rc::new(RefCell::new(HashMap::new()));
        let w = primary(RESET, PERIOD_MIN);
        let (pct, tone, caption) = quota_projection(&hist, &cache, "codex", &w, 2.0, NOW, NOW)
            .expect("no store still draws");
        assert_eq!(pct, 20.0);
        assert_eq!(tone, 1);
        assert_eq!(caption, "On pace · ~20% at reset");
    }

    #[test]
    fn history_tokens_add_a_burn_figure_to_the_same_caption() {
        let hist: HistoryShared = Rc::new(RefCell::new(None));
        let cache: ProjectionCache = Rc::new(RefCell::new(HashMap::new()));
        // Pre-seeded rather than fetched: `cached_window_tokens` never calls
        // `fetch` on a hit, so this never touches `hist` (left empty above) —
        // the same reason a real tick only ever asks the store once.
        cache
            .borrow_mut()
            .insert(("codex".to_string(), START), Some(3_600));
        let w = primary(RESET, PERIOD_MIN);
        let (pct, tone, caption) = quota_projection(&hist, &cache, "codex", &w, 2.0, NOW, NOW)
            .expect("open window, past the floor");
        assert_eq!(pct, 20.0);
        assert_eq!(tone, 1);
        // 3_600 tokens over 0.5h (1_800s) is 7_200/h, formatted "7.2K".
        assert_eq!(caption, "burn 7.2K/h · On pace · ~20% at reset");
    }

    #[test]
    fn an_extra_window_never_shows_a_burn_figure_even_with_history() {
        let hist: HistoryShared = Rc::new(RefCell::new(None));
        let cache: ProjectionCache = Rc::new(RefCell::new(HashMap::new()));
        cache
            .borrow_mut()
            .insert(("codex".to_string(), START), Some(3_600));
        let w = Window {
            role: Role::Extra,
            ..primary(RESET, PERIOD_MIN)
        };
        let (pct, tone, caption) = quota_projection(&hist, &cache, "codex", &w, 2.0, NOW, NOW)
            .expect("an Extra window still draws its own hatch");
        assert_eq!(pct, 20.0);
        assert_eq!(tone, 1);
        assert_eq!(
            caption, "On pace · ~20% at reset",
            "an Extra window's tokens are the account's, not this window's own"
        );
    }
}

#[cfg(all(test, feature = "history"))]
mod projection_cache_tests {
    use super::*;

    /// A hit must never run `fetch` — the whole point of the memo is that a
    /// tick asking the same (provider, start) more than once only touches
    /// the store on the first ask.
    #[test]
    fn a_cached_key_never_calls_fetch_again() {
        let cache: ProjectionCache = Rc::new(RefCell::new(HashMap::new()));
        let calls = Cell::new(0u32);
        let key = ("claude".to_string(), 1_000u64);

        let first = cached_window_tokens(&cache, key.clone(), || {
            calls.set(calls.get() + 1);
            Some(42)
        });
        assert_eq!(first, Some(42));
        assert_eq!(calls.get(), 1);

        let second = cached_window_tokens(&cache, key.clone(), || {
            calls.set(calls.get() + 1);
            Some(0) // would prove a re-fetch happened if this won
        });
        assert_eq!(
            second,
            Some(42),
            "the cached figure must survive, not the miss path's"
        );
        assert_eq!(calls.get(), 1, "the second ask must not have called fetch");

        // A different key is a genuine miss and does call `fetch`.
        let other = cached_window_tokens(&cache, ("codex".to_string(), 1_000), || {
            calls.set(calls.get() + 1);
            Some(7)
        });
        assert_eq!(other, Some(7));
        assert_eq!(calls.get(), 2);
    }

    /// `None` — "nothing counted yet" — is itself a cacheable answer, not a
    /// miss to retry every tick.
    #[test]
    fn a_cached_none_also_survives_without_a_refetch() {
        let cache: ProjectionCache = Rc::new(RefCell::new(HashMap::new()));
        let calls = Cell::new(0u32);
        let key = ("claude".to_string(), 1_000u64);

        let first = cached_window_tokens(&cache, key.clone(), || {
            calls.set(calls.get() + 1);
            None
        });
        assert_eq!(first, None);
        let second = cached_window_tokens(&cache, key, || {
            calls.set(calls.get() + 1);
            Some(99)
        });
        assert_eq!(
            second, None,
            "the cached miss must not be overwritten by a later fetch"
        );
        assert_eq!(calls.get(), 1);
    }
}

/// Spawn the one-at-a-time history scan: the worker opens its own store
/// handle, ticks the incremental scanner over every `[history]` manifest —
/// each manifest's declared `[[option]]`s resolving its own `root` — and
/// commits, then hands that same store to the slow timer over the channel.
/// Sending the store the worker already has, rather than a notification the
/// UI thread would answer by opening its own copy, is what keeps
/// `days.jsonl` off the UI thread after startup — the object in hand is
/// already exactly what a fresh `open` of the just-committed directory would
/// produce. The `busy` cell is the one-thread-at-a-time rule [`Fetching`]
/// gives provider fetches: a still-running scan is left to finish, never
/// stacked with a second walker on the same directories.
#[cfg(feature = "history")]
fn spawn_history_scan(ctx: &Ctx) {
    if ctx
        .history_io
        .busy
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    // Every manifest id the registry has, enabled or not — a provider
    // merely toggled off for this run must keep whatever claim it holds
    // on a shared path, not have it silently taken over and never handed
    // back. Collected before the filter below, and as owned `String`s so
    // it can move into the scan thread with `manifests`.
    let known: std::collections::HashSet<String> =
        ctx.plugins.borrow().iter().map(|m| m.id.clone()).collect();
    // If a later edit ever moved this below the enabled filter (deriving
    // `known` from `manifests` instead of the full registry), a provider
    // disabled this run would silently disappear from `known` too, and a
    // live claim on a path a differently-provider'd walk also reaches
    // would go stale and get taken over for no reason. This only catches
    // the mistake when something is actually disabled, the same as the
    // bug itself only shows up then.
    debug_assert!(
        ctx.plugins.borrow().iter().all(|m| known.contains(&m.id)),
        "known must mirror the full registry, taken before the enabled filter below"
    );
    let manifests: Vec<PluginManifest> = ctx
        .plugins
        .borrow()
        .iter()
        .filter(|m| m.history.is_some() && plugin_enabled(m))
        .cloned()
        .collect();
    if manifests.is_empty() {
        ctx.history_io
            .busy
            .store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    }
    let tx = ctx.history_io.tx.clone();
    let busy = ctx.history_io.busy.clone();
    // `Builder::spawn` rather than `thread::spawn`: a refused spawn must
    // not panic with `busy` already raised — see `spawn_plugin_fetch`.
    if std::thread::Builder::new()
        .spawn(move || {
            let report_done = |store: Option<tickover::history::store::HistoryStore>| {
                busy.store(false, std::sync::atomic::Ordering::SeqCst);
                if let Some(store) = store {
                    let _ = tx.send(store);
                }
            };
            // A panic in a scan must still release `busy` — otherwise the
            // card would sit on "scanning…" forever and never scan again.
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let dir = tickover::history::default_dir()?;
                // `tickover stats` can scan this same store concurrently —
                // the lock serializes open+scan+commit across processes.
                let _lock = tickover::history::store::lock_store(&dir).ok()?;
                let mut store = tickover::history::store::HistoryStore::open(&dir).ok()?;
                let known: std::collections::HashSet<&str> =
                    known.iter().map(|s| s.as_str()).collect();
                // Resumable ticks: a pass that stopped on its wall-clock
                // budget reports `partial`; a cold corpus takes a few.
                for _ in 0..8 {
                    let scans = tickover::history::scan_tick(
                        &mut store,
                        &manifests,
                        &known,
                        &plugin_options,
                    );
                    if let Err(e) = store.commit() {
                        diag::line(format!("history: store commit failed: {e}"));
                        return None;
                    }
                    if !scans.iter().any(|s| s.outcome.partial) {
                        break;
                    }
                }
                Some(store)
            }));
            match run {
                Ok(store) => report_done(store),
                Err(_) => {
                    diag::line("history: scan thread panicked".into());
                    report_done(None);
                }
            }
        })
        .is_err()
    {
        ctx.history_io
            .busy
            .store(false, std::sync::atomic::Ordering::SeqCst);
        diag::line("history: could not spawn the scan thread".into());
    }
}
#[cfg(not(feature = "history"))]
fn spawn_history_scan(_: &Ctx) {}

/// Whether the tick must call `sync_activity` on its own even though the
/// scan channel produced no store to install this pass — the shape a scan
/// that ends without one leaves (no history directory yet, a lock that
/// could not be taken, a commit failure, a panic mid-scan): `busy` clears
/// either way, but only the channel side of a finished scan is what
/// normally triggers a resync. Without this, `still_busy` going `false`
/// with nothing sent leaves the card showing "scanning…" until some
/// unrelated event — a range toggle, the next scan's own successful commit
/// — happens to call `sync_activity` for an unrelated reason.
#[cfg(feature = "history")]
fn scan_ended_without_a_store(card_shows_scanning: bool, still_busy: bool) -> bool {
    card_shows_scanning && !still_busy
}

/// Push the Activity card's data to the window for whichever range its
/// toggle currently shows. Every caller that can change what the card should
/// show — start-up, `refresh_all` (enable/disable, a surface opt-in, reset,
/// an option change), remove, importing a manifest, an install or update
/// from the registry, the range toggle, the first-run button, and either end
/// of a history scan — comes through here, one code path, so a toggle and
/// fresh data can never disagree about what the card means.
///
/// Always calls [`activity_data`], even with no `[history]` manifest at
/// all — that function's own `visible` decides whether the card shows,
/// computed fresh from `plugins` every time. A call that returned early
/// instead left whatever `ActivityData` a previous, non-empty set had
/// produced on screen: the card, and the provider it last named, surviving
/// the very set that named it going empty.
#[cfg(feature = "history")]
fn sync_activity(app: &AppWindow, ctx: &Ctx) {
    use tickover::history::query::{PanelRange, Totals};
    let plugins = ctx.plugins.borrow();
    // Design §6: "not counted" names providers that cannot publish local
    // history — the ones with no `[history]` section, like Copilot. A
    // provider that declares history but saw no usage in range is counted;
    // its contribution is simply zero.
    let quota_only: Vec<String> = plugins
        .iter()
        .filter(|m| m.history.is_none() && plugin_enabled(m))
        .map(|m| m.id.clone())
        .collect();
    // Buckets from a disabled provider stay on disk but leave every
    // figure — same rule the scan and the card's coverage apply.
    let enabled: std::collections::HashSet<String> = plugins
        .iter()
        .filter(|m| plugin_enabled(m))
        .map(|m| m.id.clone())
        .collect();
    let range = match app.get_activity_range() {
        1 => PanelRange::Week,
        2 => PanelRange::Month,
        _ => PanelRange::Day,
    };
    let cost_fn: tickover::history::query::CostFn = config::history_cost_estimate()
        .then_some(&|_: &str, m: &str, t: &Totals| tickover::history::pricing::cost_usd(m, t));
    let sum =
        ctx.history.borrow().as_ref().map(|store| {
            tickover::history::query::panel(store, range, &quota_only, &enabled, cost_fn)
        });
    if std::env::var_os("TICKOVER_DEBUG_ACTIVITY").is_some() {
        if let Some(s) = &sum {
            eprintln!(
                "activity: state={:?} headline={} spark={:?} segs={:?} delta={:?}",
                s.state, s.headline, s.spark, s.segments, s.delta,
            );
        }
    }
    let scanning = ctx
        .history_io
        .busy
        .load(std::sync::atomic::Ordering::Relaxed);
    // The strip appearing or hiding changes the card's real height — the
    // list's cap already paid for it only if it was visible when measured,
    // so a toggle while the panel is open must re-measure before the bottom
    // edge rides off the screen (or a dead 240px stays reserved).
    let was_visible = app.get_activity().visible;
    app.set_activity(activity_data(sum.as_ref(), range, &plugins, scanning));
    if app.get_activity().visible != was_visible {
        sync_providers_cap(app, &ctx.anchor);
    }
}
#[cfg(not(feature = "history"))]
fn sync_activity(_: &AppWindow, _: &Ctx) {}

/// Render a [`PanelSummary`](tickover::history::query::PanelSummary) into
/// the card's Slint struct — every string and fraction the UI needs, so
/// `ui/app.slint` draws and never computes.
#[cfg(feature = "history")]
fn activity_data(
    sum: Option<&tickover::history::query::PanelSummary>,
    range: tickover::history::query::PanelRange,
    plugins: &[PluginManifest],
    scanning: bool,
) -> ActivityData {
    use tickover::history::query::{PanelRange, PanelState, PanelSummary};
    let empty = PanelSummary::default();
    let sum = sum.unwrap_or(&empty);
    let delta_tail = match range {
        PanelRange::Day => "vs 7d avg",
        PanelRange::Week => "vs prev 7d",
        PanelRange::Month => "vs prev 30d",
    };
    let range_name = match range {
        PanelRange::Day => "the last 24h",
        PanelRange::Week => "the last 7 days",
        PanelRange::Month => "the last 30 days",
    };
    let (first_run, empty_range) = match sum.state {
        PanelState::FirstRun => (true, false),
        PanelState::EmptyRange => (false, true),
        PanelState::Data => (false, false),
    };
    let caption = if empty_range {
        format!("tokens in {range_name}")
    } else {
        "tokens".to_string()
    };
    let (empty_line1, empty_line2, last_when, last_where) = match sum.state {
        PanelState::FirstRun => (
            "No local history yet.".to_string(),
            "Quota tracking already works above. Token history appears after \
             your first CLI session — tickover reads it from log files on \
             this machine and never uploads anything."
                .to_string(),
            String::new(),
            String::new(),
        ),
        PanelState::EmptyRange => {
            let (when, wher) = sum
                .last_seen
                .as_ref()
                .map(|(t, p)| (t.format("%b %-d %H:%M").to_string(), p.clone()))
                .unwrap_or_default();
            (
                if when.is_empty() {
                    "Quiet stretch.".to_string()
                } else {
                    "Quiet day. Last session was".to_string()
                },
                String::new(),
                when,
                wher,
            )
        }
        PanelState::Data => Default::default(),
    };
    // Partial coverage (design §6-B): the uncounted providers are named in
    // the legend's right side, a warn-icon note says why, and the token bar
    // keeps a dashed slot where their share would sit.
    let missing_names: Vec<String> = sum
        .not_counted
        .iter()
        .map(|id| {
            plugins
                .iter()
                .find(|m| &m.id == id)
                .map(|m| m.name.clone())
                .unwrap_or_else(|| id.clone())
        })
        .collect();
    let partial = !missing_names.is_empty();
    let not_counted = if partial {
        format!("{} not counted", missing_names.join(", "))
    } else {
        String::new()
    };
    let note = if partial {
        format!(
            "{} publish{} no local token history — totals here exclude {}.",
            missing_names.join(", "),
            if missing_names.len() == 1 { "es" } else { "" },
            if missing_names.len() == 1 {
                "it"
            } else {
                "them"
            },
        )
    } else {
        String::new()
    };
    // The dashed slot's width is the share of *providers* not counted —
    // a real number (how many enabled providers publish no history), not
    // an invented token share. Segment weights rescale so the bar still
    // totals one: counted providers keep `counted/total` of it.
    let counted_providers = plugins
        .iter()
        .filter(|m| m.history.is_some() && plugin_enabled(m))
        .count();
    let total_providers = (counted_providers + sum.not_counted.len()).max(1) as f32;
    let seg_scale = counted_providers as f32 / total_providers;
    let missing_share = if partial {
        sum.not_counted.len() as f32 / total_providers
    } else {
        0.0
    };
    let footer_left = match sum.state {
        PanelState::EmptyRange => format!("streak ended at {}d", sum.streak_ended),
        _ => format!(
            "{}-day streak · {} {}",
            sum.streak_days,
            sum.sessions,
            if sum.sessions == 1 {
                "session"
            } else {
                "sessions"
            }
        ),
    };
    // The card's own reason to exist: at least one enabled provider that can
    // actually publish local history. Read here, not assumed by a caller
    // that stopped calling this at all once the set went empty — that left
    // whatever `ActivityData` this call last produced on screen, headline
    // and all, for a provider the set no longer contains.
    let visible = plugins
        .iter()
        .any(|m| m.history.is_some() && plugin_enabled(m));
    ActivityData {
        visible,
        first_run,
        scanning,
        empty_range,
        headline: ss(stats_cli::fmt_tokens(sum.headline)),
        caption: ss(caption),
        delta: ss(sum
            .delta
            .map(|d| format!("{:+.0}%", d * 100.0))
            .unwrap_or_default()),
        delta_good: sum.delta.map(|d| d >= 0.0).unwrap_or(true),
        delta_tail: ss(delta_tail),
        spark: ModelRc::new(VecModel::from(
            sum.spark
                .iter()
                .enumerate()
                .map(|(i, h)| SparkBar {
                    h: *h,
                    current: i + 1 == sum.spark.len(),
                })
                .collect::<Vec<_>>(),
        )),
        seg_cache_read: sum.segments[0] * seg_scale,
        seg_cache_write: sum.segments[1] * seg_scale,
        seg_input: sum.segments[2] * seg_scale,
        seg_output: sum.segments[3] * seg_scale,
        has_cache_write: sum.segments[1] > 0.0,
        missing_share,
        legend_cached: ss(sum
            .cache_hit_pct
            .map(|p| format!("cached {p:.0}%"))
            .unwrap_or_default()),
        legend_in: ss(format!("in {}", stats_cli::fmt_tokens(sum.in_tokens))),
        legend_out: ss(format!("out {}", stats_cli::fmt_tokens(sum.out_tokens))),
        // A trailing `*` is the only room this row has: no caption line
        // of its own, and no tooltip is wired to it. The same shorthand
        // the CLI and the report use for the same condition.
        legend_cost: ss(sum
            .est_cost
            .map(|c| {
                if sum.est_cost_partial {
                    format!("est. ${c:.2}*")
                } else {
                    format!("est. ${c:.2}")
                }
            })
            .unwrap_or_default()),
        // The bright figure — the Slint row adds the dim "counted" word.
        legend_counted: ss(if partial {
            stats_cli::fmt_tokens(sum.headline)
        } else {
            String::new()
        }),
        not_counted: ss(not_counted),
        note: ss(note),
        projects: ModelRc::new(VecModel::from(
            sum.projects
                .iter()
                .map(|(name, share, tokens)| ActivityProject {
                    name: ss(name.clone()),
                    share: *share,
                    value: ss(stats_cli::fmt_tokens(*tokens)),
                })
                .collect::<Vec<_>>(),
        )),
        footer_left: ss(footer_left),
        empty_line1: ss(empty_line1),
        empty_line2: ss(empty_line2),
        last_when: ss(last_when),
        last_where: ss(last_where),
    }
}

#[cfg(all(test, feature = "history"))]
mod activity_data_tests {
    use super::*;

    /// A manifest with a `[history]` section and nothing else the card
    /// needs — order and enabled state are what these tests vary. `id`
    /// doubles as `menu_label`, capped at 16 characters, so callers pass a
    /// short one.
    fn history_manifest_toml(id: &str) -> String {
        format!(
            r#"
            id         = "{id}"
            name       = "{id}"
            menu_label = "{id}"
            order      = 1
            engine     = "log-file"
            requires_reader = ["reading-history"]
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode = "assumed"
            assumed = 300
            [windows.source]
            used_percent_path = "p"
            resets_at_path = "r"
            [logfile]
            root = "~/.x"
            glob = "*.jsonl"
            container_key = "rate_limits"
            [history]
            format = "codex-rollouts"
            root   = "~/.x"
            glob   = "*.jsonl"
            "#
        )
    }

    fn history_manifest(id: &str) -> PluginManifest {
        PluginManifest::from_str(&history_manifest_toml(id))
            .expect("valid manifest with a [history] section")
    }

    /// The same shape, minus `[history]` — a quota-only provider (Copilot,
    /// in the shipped set).
    fn quota_only_manifest(id: &str) -> PluginManifest {
        let toml = format!(
            r#"
            id         = "{id}"
            name       = "{id}"
            menu_label = "{id}"
            order      = 1
            engine     = "log-file"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode = "assumed"
            assumed = 300
            [windows.source]
            used_percent_path = "p"
            resets_at_path = "r"
            [logfile]
            root = "~/.x"
            glob = "*.jsonl"
            container_key = "rate_limits"
            "#
        );
        PluginManifest::from_str(&toml).expect("valid manifest with no [history] section")
    }

    /// The empty `PanelSummary` [`activity_data`] falls back to when `sum`
    /// is `None` — every test below asks about `visible` alone, never the
    /// figures a real store would fill in.
    fn no_summary() -> Option<&'static tickover::history::query::PanelSummary> {
        None
    }

    /// No manifest publishes history at all: the card the comment at its own
    /// head promises stays hidden must actually be hidden, not whatever the
    /// caller last set it to.
    #[test]
    fn no_history_publishing_provider_is_not_visible() {
        let plugins = Vec::new();
        let data = activity_data(
            no_summary(),
            tickover::history::query::PanelRange::Day,
            &plugins,
            false,
        );
        assert!(
            !data.visible,
            "an empty provider set has nothing to publish — the card must be hidden"
        );
    }

    /// A provider with no `[history]` section (Copilot, say) is the same as
    /// none at all for this purpose: quota-only manifests never make the
    /// card visible.
    #[test]
    fn a_quota_only_provider_does_not_make_the_card_visible() {
        let plugins = vec![quota_only_manifest("quota-only")];
        let data = activity_data(
            no_summary(),
            tickover::history::query::PanelRange::Day,
            &plugins,
            false,
        );
        assert!(
            !data.visible,
            "a manifest with no [history] must not show the card"
        );
    }

    /// Disabling the plugin that owns the only `[history]` section hides the
    /// card — the empty set is what `plugin_enabled` reads once the config
    /// override lands, not merely the manifest going away.
    #[test]
    fn disabling_the_last_history_provider_hides_the_card() {
        let id = "activity-hist";
        let m = history_manifest(id);
        let plugins = vec![m];

        config::set_plugin_enabled(id, true);
        let shown = activity_data(
            no_summary(),
            tickover::history::query::PanelRange::Day,
            &plugins,
            false,
        );
        assert!(
            shown.visible,
            "an enabled [history] provider must show the card"
        );

        config::set_plugin_enabled(id, false);
        let hidden = activity_data(
            no_summary(),
            tickover::history::query::PanelRange::Day,
            &plugins,
            false,
        );
        assert!(
            !hidden.visible,
            "disabling the only [history] provider must hide the card"
        );

        config::set_plugin_enabled(id, true);
        let shown_again = activity_data(
            no_summary(),
            tickover::history::query::PanelRange::Day,
            &plugins,
            false,
        );
        assert!(
            shown_again.visible,
            "re-enabling it must show the card again"
        );

        config::remove_plugin_keys(id);
    }

    /// The legend's cost figure has no caption line of its own and no
    /// tooltip wired to it — a trailing `*` is the only way this row can
    /// say the estimate left a model out, and nothing else guards it.
    #[test]
    fn legend_cost_carries_a_marker_when_the_estimate_is_partial() {
        let sum = tickover::history::query::PanelSummary {
            est_cost: Some(4.5),
            est_cost_partial: true,
            ..Default::default()
        };
        let data = activity_data(
            Some(&sum),
            tickover::history::query::PanelRange::Day,
            &[],
            false,
        );
        assert_eq!(data.legend_cost.as_str(), "est. $4.50*");
    }

    #[test]
    fn legend_cost_carries_no_marker_when_the_estimate_is_complete() {
        let sum = tickover::history::query::PanelSummary {
            est_cost: Some(4.5),
            est_cost_partial: false,
            ..Default::default()
        };
        let data = activity_data(
            Some(&sum),
            tickover::history::query::PanelRange::Day,
            &[],
            false,
        );
        assert_eq!(data.legend_cost.as_str(), "est. $4.50");
    }
}

#[cfg(all(test, feature = "history"))]
mod scan_sync_tests {
    use super::*;

    /// The regression: a scan whose worker thread never sent a store — no
    /// history directory yet, a lock that could not be taken, a commit
    /// failure, a panic mid-scan — cleared `busy` but left the card's own
    /// "scanning…" state stuck, because nothing besides the channel receive
    /// used to call `sync_activity`.
    #[test]
    fn a_scan_that_never_sends_a_store_still_needs_a_resync() {
        assert!(
            scan_ended_without_a_store(true, false),
            "card still says scanning, busy already cleared: must resync"
        );
        assert!(
            !scan_ended_without_a_store(true, true),
            "still actually busy: the scan hasn't ended yet"
        );
        assert!(
            !scan_ended_without_a_store(false, false),
            "the card already agrees: nothing to reconcile"
        );
        assert!(
            !scan_ended_without_a_store(false, true),
            "busy again (a fresh scan) while the card still said so: not this case"
        );
    }
}

/// The plugin id a report row's history lookups key on — the owning
/// manifest's id, never the reading's own: a multi-surface provider's history
/// is filed once, under its plugin id, and a reading id like `claude-cli` has
/// never been a key into it. Split out from [`open_history_report`] so a
/// two-surface fixture can pin the answer without a live store.
#[cfg(feature = "history")]
fn report_row_id(plugins: &[PluginManifest], r: &ProviderReading) -> String {
    owning_manifest(plugins, &r.id)
        .map(|m| m.id.clone())
        .unwrap_or_else(|| r.id.clone())
}

/// The window a provider's RIGHT NOW card is about: the 5-hour one, or the
/// weekly one while no 5-hour figure is reported, so a provider between
/// sessions keeps its card instead of dropping out of the report.
#[cfg(feature = "history")]
fn report_window(r: &ProviderReading) -> Option<&Window> {
    [r.primary_window(), r.secondary_window()]
        .into_iter()
        .flatten()
        .find(|w| w.used_percent.is_some())
}

/// "Full report ↗": render the HTML report from the in-memory snapshot and
/// hand it to the browser. Runs on the callback — `compute` is a single
/// pass over buckets the store already holds, so no worker is worth the
/// plumbing. A failed write is a diag line, not a panel error.
#[cfg(feature = "history")]
fn open_history_report(ctx: &Ctx) {
    let store = ctx.history.borrow();
    let Some(store) = store.as_ref() else { return };
    let plugins = ctx.plugins.borrow();
    let enabled: std::collections::HashSet<String> = plugins
        .iter()
        .filter(|m| plugin_enabled(m))
        .map(|m| m.id.clone())
        .collect();
    let stats =
        tickover::history::query::compute(store, tickover::history::query::ALL_DAYS, &enabled);
    let now = now_unix();
    // The panel's live readings become the report's RIGHT NOW cards — same
    // primary window, same projection math the quota blocks already drew,
    // keyed the same way: by the owning plugin's id ([`report_row_id`]), so a
    // multi-surface provider's burn figure is found under the id its history
    // was actually filed under, not one of its reading ids.
    let quota: Vec<tickover::history::report::QuotaNow> = readings(&plugins, &ctx.cache.borrow())
        .iter()
        .filter_map(|r| {
            let w = report_window(r)?;
            let used = w.used_percent?;
            // A RIGHT NOW report card must share the panel's freshness gate:
            // without a current source observation, an old percentage would
            // otherwise acquire a brand-new forecast just because this report
            // happened to be opened later. `sampled_at()` returns `None` for
            // both stale-known and timestamp-unknown readings.
            let manifest = owning_manifest(&plugins, &r.id);
            let sampled_at = reading_freshness(manifest, r, now).sampled_at()?;
            let id = report_row_id(&plugins, r);
            let proj = quota_projection(
                &ctx.history,
                &ctx.projection_cache,
                &id,
                w,
                used,
                sampled_at,
                now,
            );
            let weekly = w
                .period_minutes
                .map_or(w.role == Role::Secondary, |m| m > 720);
            let name = window_title(w);
            let (_, rel, at, ..) =
                window_view(now, used, w.resets_at, w.period_minutes, weekly, &name);
            let reset_hint = if rel.is_empty() {
                at.clone()
            } else if at.is_empty() {
                rel
            } else {
                format!("{rel} · {at}")
            };
            // Only once the hatch itself drew (so the report never states a
            // burn rate for a window the panel's own floor already refused),
            // and from the very lookup `quota_projection` just made:
            // `cached_window_tokens` answers a hit straight from the cache,
            // so this never asks the store a second time.
            let burn_per_hour = proj.as_ref().and_then(|_| {
                let start = window_hatch_start(w)?;
                let elapsed_h = sampled_at.saturating_sub(start).max(1) as f64 / 3600.0;
                cached_window_tokens(&ctx.projection_cache, (id.clone(), start), || {
                    tickover::history::query::window_tokens(store, &id, start)
                })
                .map(|tokens| (tokens as f64 / elapsed_h).round() as u64)
            });
            Some(tickover::history::report::QuotaNow {
                provider: id,
                label: name,
                used_pct: used,
                projected_pct: proj.map(|p| p.0 as f64),
                reset_hint,
                burn_per_hour,
            })
        })
        .collect();
    let sources = tickover::history::declared_sources(&plugins);
    let cost_on = config::history_cost_estimate();
    let data = tickover::history::report_data::build(store, &stats, &enabled, cost_on);
    match tickover::history::report::write(&stats, None, cost_on, &quota, &sources, &data) {
        Ok(path) => stats_cli::open_in_browser(&path),
        Err(e) => diag::line(format!("history: report write failed: {e}")),
    }
}
#[cfg(not(feature = "history"))]
fn open_history_report(_: &Ctx) {}

/// The projection closure `window_rows` consults per window — returns
/// `(projected_pct, tone, burn_line)` or `None` when the window's own bounds
/// and timing give the pace nothing honest to draw (closed, barely open, or
/// nothing spent yet — see `quota_pace`); local history only ever changes
/// what `burn_line` says, never whether one is drawn at all. The `+ 'a` bound
/// keeps a borrowed closure legal — a bare `dyn Fn` alias defaults to
/// `'static` and only `'static` closures pass.
type ProjectionFn<'a> = dyn Fn(&Window, f64) -> Option<(f32, i32, String)> + 'a;

/// Build one `WindowData` row from a reading window and the percentage it
/// reported. The window's `role` decides the tooltip name and clock format
/// (5-hour vs weekly); its numbers drive the bar, countdown and pace via
/// [`window_view`].
///
/// `used` is passed rather than read back off the window because only a window
/// that reported one becomes a row at all — the caller establishes that, and
/// taking it as an argument keeps this from carrying a second, unreachable
/// shape for the case it has already excluded.
/// Whether a reported window is an unstarted floating-reset placeholder: `0%`
/// consumed with `resets_at` sitting roughly one full period from `now`
/// (providers like Antigravity advance `resetTime = now + period` until the
/// first request starts the window). Showing a fake countdown for an unstarted
/// window misleads the panel, so render it in the compact `not started` form.
fn is_unstarted_floating_window(
    now: u64,
    used: f64,
    resets_at: Option<u64>,
    period_minutes: Option<u64>,
) -> bool {
    if used != 0.0 {
        return false;
    }
    let (Some(reset), Some(mins)) = (resets_at, period_minutes.filter(|m| *m > 0)) else {
        return false;
    };
    let period = mins.saturating_mul(60);
    let slack = (period / 10).min(120);
    reset >= now.saturating_add(period.saturating_sub(slack))
}

fn window_data(now: u64, w: &Window, used: f64, proj: Option<(f32, i32, String)>) -> WindowData {
    // Whether the reset clock carries a date. A week away needs one; five
    // hours away does not. Decided by length when the window states one —
    // the same rule `window_title`/`window_title_of` already use to choose
    // between "Weekly limit"/"Daily limit"/an hour count and a plain
    // `{label} limit`, so the two agree instead of a `role = "primary"`
    // window with a 10 080-minute period getting a "Weekly limit" caption
    // and an undated countdown underneath it. Without a stated length this
    // falls back to the old role default (`Secondary` is weekly, `Primary`
    // is not) rather than always reading as short: a `Secondary` window that
    // never declares `period_minutes` is exactly the case a date matters
    // most for, and `role == Extra` had no better answer than the role
    // either.
    let name = window_title(w);
    if is_unstarted_floating_window(now, used, w.resets_at, w.period_minutes) {
        return WindowData {
            label: ss(&name),
            pct: 0.0,
            not_started: true,
            reset_rel: ss(""),
            reset_rel_kind: ResetRelKind::Unknown,
            reset_at: ss(""),
            tooltip: ss(""),
            proj_pct: 0.0,
            proj_tone: 1,
            burn_line: ss(""),
        };
    }
    let weekly = w
        .period_minutes
        .map_or(w.role == Role::Secondary, |m| m > 720);
    let (kind, rel, at, tooltip, _, _) =
        window_view(now, used, w.resets_at, w.period_minutes, weekly, &name);
    WindowData {
        label: ss(&name),
        pct: used as f32,
        not_started: false,
        reset_rel: ss(rel),
        reset_rel_kind: kind,
        reset_at: ss(at),
        tooltip: ss(tooltip),
        proj_pct: proj.as_ref().map(|p| p.0).unwrap_or(0.0),
        proj_tone: proj.as_ref().map(|p| p.1).unwrap_or(1),
        burn_line: ss(proj.as_ref().map(|p| p.2.as_str()).unwrap_or("")),
    }
}

// ── Balance rows ──────────────────────────────────────────────────────────

/// The balance rows one provider's section shows: exactly what the current
/// reading states, no more. Unlike [`window_rows`] there is no hysteresis: a
/// balance carries no length to project a "still inside its own period"
/// window from — `Balance::period_end` is a date, not a duration, so there is
/// nothing to hold a stale row open with — and a balance the provider stops
/// reporting simply stops being drawn.
fn balance_rows(r: &ProviderReading, now: u64) -> Vec<(String, BalanceData)> {
    // Asked once here rather than inside `balance_data`: it is a fact about
    // the whole reading, and a single balance has no way to know it on its
    // own.
    let quota_blocked = r.quota_status.as_ref().is_some_and(|q| q.is_blocked());
    r.balances
        .iter()
        .filter_map(|b| balance_data(now, b, quota_blocked).map(|bd| (b.key.clone(), bd)))
        .collect()
}

/// Build one `BalanceData` row from a balance, or `None` once there is
/// nothing left on it to draw.
///
/// `quota_blocked` is `reading.quota_status.is_blocked()` — when the quota
/// level has already stated the refusal, this balance's own `limit_reached`
/// would only say the same sentence again, so it is dropped here. And if
/// that sentence was the only thing this balance had (a row whose sole
/// stated field is `limit_reached`), the row itself is dropped with it: a
/// label beside empty space reads as a rendering fault, exactly what
/// `Balance::is_stated` exists to keep off the panel at parse time — and
/// this dedup can produce that same emptiness at render time just as easily.
///
/// `b.unlimited` short-circuits the used/cap/remaining pairing below to a
/// single "Unlimited" caption — see that field's own doc.
fn balance_data(now: u64, b: &Balance, quota_blocked: bool) -> Option<BalanceData> {
    let mut lines = Vec::new();
    // Which of the two pairs this balance has, if either: a ceiling with what
    // was spent against it, or the same ceiling with what is left of it. Asked
    // once, because the answer decides both what the first line says and
    // whether `remaining` still needs a line of its own.
    let remainder_paired = b.remainder_pair_is_comparable();
    // The provider stated this bucket has no ceiling at all — drawn as a
    // caption of its own, not a used/cap pair: `used`/`cap`/`remaining` are
    // never populated for an unlimited balance
    // (`plugin::engine_http::build_balance`), so without this branch the
    // pairing logic below would see nothing to draw and drop the row
    // entirely — turning the "0/0 reads as exhausted" ambiguity `unlimited`
    // exists to resolve into a row that simply vanishes instead.
    if b.unlimited {
        lines.push("Unlimited".to_string());
    } else if b.pair_is_comparable() {
        // `pair_is_comparable` already established both are `Some` — asked
        // again as `if let` rather than assumed with `.unwrap()`, because
        // that guarantee lives in a method this function does not re-derive.
        if let (Some(used), Some(cap)) = (&b.used, &b.cap) {
            lines.push(format!(
                "used {} / cap {}",
                format_amount(used),
                format_amount(cap)
            ));
        }
    } else if remainder_paired {
        if let (Some(remaining), Some(cap)) = (&b.remaining, &b.cap) {
            lines.push(format!(
                "remaining {} / cap {}",
                format_amount(remaining),
                format_amount(cap)
            ));
        }
    } else {
        if let Some(used) = &b.used {
            lines.push(format!("used {}", format_amount(used)));
        }
        if let Some(cap) = &b.cap {
            lines.push(format!("cap {}", format_amount(cap)));
        }
    }
    if !remainder_paired {
        if let Some(remaining) = &b.remaining {
            lines.push(format!("remaining {}", format_amount(remaining)));
        }
    }

    // The provider's own percentage, and only that: nothing here divides
    // `used` by `cap`. See `BalanceAmount`'s own docs for why a figure this
    // app derived would be indistinguishable on screen from one the
    // provider actually sent.
    // Printed as the provider stated it: no rounding, no clamping. `25.5`
    // rounded to `26%` is a figure nobody sent, sitting beside figures that
    // were — the same rule that forbids computing a percentage from used and
    // cap forbids adjusting one that arrived.
    let percent_line = b
        .stated_percent
        .map(|p| format!("{}% used", format_bare_number(p)))
        .unwrap_or_default();

    let period_line = b
        .period_end
        .map(|end| balance_period_line(now, end))
        .unwrap_or_default();

    let notice = if b.limit_reached == Some(true) && !quota_blocked {
        "spending limit reached".to_string()
    } else {
        String::new()
    };

    // A period end alone does not hold a row up: every month has one, and a
    // caption with a date beside empty space announces a balance whose size
    // nobody stated. `Balance::is_stated` refuses that shape at parse time;
    // dedup can produce it again here, one figure later.
    if lines.is_empty() && percent_line.is_empty() && notice.is_empty() {
        return None;
    }

    Some(BalanceData {
        label: ss(&b.label),
        amount_line: ss(lines.join("\n")),
        percent_line: ss(&percent_line),
        period_line: ss(&period_line),
        notice: ss(&notice),
    })
}

/// One balance figure, in whichever form the provider stated it — mirrors
/// `BalanceAmount`'s three variants one-for-one and adds nothing: a `Text`
/// value is already the provider's own words, sanitized at parse time, so it
/// is printed exactly as received.
fn format_amount(a: &BalanceAmount) -> String {
    match a {
        BalanceAmount::Money {
            minor,
            currency,
            exponent,
        } => {
            format!("{} {currency}", format_money_minor(*minor, *exponent))
        }
        // The unit is the manifest author's word, printed beside the figure
        // when they gave one and omitted when they did not — never supplied
        // here, since a unit this app chose would be indistinguishable from
        // one the manifest declared.
        BalanceAmount::Number { value, unit } => match unit {
            Some(u) => format!("{} {u}", format_bare_number(*value)),
            None => format_bare_number(*value),
        },
        BalanceAmount::Text(s) => s.clone(),
    }
}

/// `10u64.pow(exponent)` below never wraps to zero and hands
/// `format_money_minor` a `scale` to divide by that turns out to be none:
/// [`engine_http::MONEY_EXPONENT_MAX`] is the only bound this app ever puts
/// on `exponent`, so checked here, at the constant, is the only place a
/// widened bound could reopen the divide-by-zero this function's own doc
/// otherwise only asserts in prose.
const _: () = assert!(10u64.checked_pow(engine_http::MONEY_EXPONENT_MAX).is_some());

/// `minor` at `exponent` digits of scale, as a plain decimal string —
/// integer arithmetic throughout, because `minor as f64 / 10f64.powi(e)`
/// loses precision exactly where money can least afford it, and
/// `minor.abs()` panics on `i64::MIN`. `exponent == 0` (a currency with no
/// minor unit) prints no decimal point at all: there is nothing after it to
/// show. Never divides by a `scale` of zero: [`engine_http::MONEY_EXPONENT_MAX`]
/// is the only bound anything in this app puts on `exponent` before it
/// reaches here, and the `const` assertion right above this function checks
/// that bound keeps `10u64.pow` from wrapping.
fn format_money_minor(minor: i64, exponent: u32) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let scale = 10u64.pow(exponent);
    let whole = minor.unsigned_abs() / scale;
    if exponent == 0 {
        return format!("{sign}{whole}");
    }
    let frac = minor.unsigned_abs() % scale;
    format!("{sign}{whole}.{frac:0width$}", width = exponent as usize)
}

/// A bare number with no stated unit (`BalanceAmount::Number`) — plain `f64`
/// `Display`, not a fixed two decimals. `BalanceAmount`'s own docs are explicit
/// that this variant's unit is unknown (Grok's is), and assuming "two decimal
/// places" would be exactly the assumption `format_money_minor` is forbidden
/// from making on the *better*-specified variant ("cents have two digits" is
/// true until the first currency for which it is not). `Display` on `f64` is
/// shortest round-trip — `25.0` prints `"25"`, `0.001` prints `"0.001"` — so a
/// JSON-sourced double prints back as the literal it arrived as, rounding
/// nothing and inventing no trailing zero.
fn format_bare_number(n: f64) -> String {
    format!("{n}")
}

/// `period_end` as a date, or a countdown to it — never as the period's own
/// length: a calendar month is 28–31 days, and stating a length would be
/// this app inventing a fact the timestamp alone cannot support. Mirrors
/// `window_view`'s date formatting: `chrono::Local`, and `.single()` →
/// `unwrap_or_default()` for a timestamp that doesn't resolve to one.
fn balance_period_line(now: u64, period_end: u64) -> String {
    use chrono::{Local, TimeZone};
    let date = Local
        .timestamp_opt(period_end as i64, 0)
        .single()
        .map(|dt| dt.format("%-d %b %Y").to_string())
        .unwrap_or_default();
    if date.is_empty() {
        return String::new();
    }
    let secs = period_end as i64 - now as i64;
    if secs <= 0 {
        // A stale reading (or a boundary the provider has already rolled
        // past) must not print a negative countdown.
        format!("period ended {date}")
    } else {
        let days = secs / 86_400;
        if days >= 1 {
            format!("ends in {days}d · {date}")
        } else {
            format!("ends today · {date}")
        }
    }
}

// ── Plugin-manager model building ──────────────────────────────────────────

/// Rebuild the whole plugin-manager model from the current manifest set and
/// config state. Cheap and rebuilt as a unit (the settings sheet has no
/// per-row animation to preserve), so a plain `set_vec` is fine.
fn refresh_plugins_model(plugin_model: &PluginRows, plugins: &[PluginManifest]) {
    plugin_model.set_vec(plugins.iter().map(plugin_row).collect::<Vec<_>>());
}

/// One argument of a displayed command line, quoted when it needs to be —
/// An arg containing whitespace, joined with the others by a bare space,
/// reads as more than one argument (`["say", "hello world"]` would show as
/// indistinguishable from `["say", "hello", "world"]`, three args pretending
/// to be two). Quoted whenever the arg has whitespace *or* already carries a
/// `"` of its own — the latter without escaping it first would let one
/// argument's quote mark appear to close another's. Display only: this never
/// feeds a shell or a process spawn, which take `ping.args` as the `Vec`
/// [`std::process::Command`] already keeps each element of, verbatim.
fn quote_command_arg(arg: &str) -> String {
    if arg.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

/// A `[ping]` rendered as the command line it will actually run. The toggle
/// that fires it is a checkbox in Settings, and a checkbox that says "ping"
/// while running something else is how a third-party manifest would get a
/// command executed without ever saying so.
fn ping_command_line(ping: &manifest::PingConfig) -> String {
    command_line(&ping.bin, &ping.args)
}

/// Every command the plugin's one ping toggle can run — `[ping]`, then each
/// `[[window_ping]]` in manifest order — joined with `"; "`. The toggle runs
/// all of them, so its label names all of them: a label naming only the
/// first would be the checkbox-says-one-thing case [`ping_command_line`]
/// exists to rule out.
fn ping_commands_label(m: &PluginManifest) -> String {
    m.ping
        .iter()
        .map(ping_command_line)
        .chain(
            m.window_ping
                .iter()
                .map(|wp| command_line(&wp.bin, &wp.args)),
        )
        .collect::<Vec<_>>()
        .join("; ")
}

fn command_line(bin: &str, args: &[String]) -> String {
    // `bin` is quoted by the same rule as the args: the checkbox shows a
    // command line, and a `bin` with whitespace in it would read as the
    // first of the args. (The validator refuses a path separator in `bin`,
    // but whitespace in a bare program name it does not — and quoting is
    // display-only either way, so quoting it always is the safe read.)
    let bin = quote_command_arg(bin);
    if args.is_empty() {
        bin
    } else {
        let args = args
            .iter()
            .map(|a| quote_command_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        format!("{bin} {args}")
    }
}

/// One plugin's manager row: its identity/engine, its effective enable and
/// ping state (from config, bridged for the well-known ids), a `SurfaceRow`
/// for each *opt-in* surface (non-opt-in surfaces are always on, so they
/// carry no toggle here), and an `OptionRow` for each declarative `[[option]]`
/// the manifest exposes, resolved to its current value.
fn plugin_row(m: &PluginManifest) -> PluginRow {
    let surfaces: Vec<SurfaceRow> = m
        .surface
        .iter()
        .filter(|s| s.opt_in)
        .map(|s| SurfaceRow {
            id: ss(&s.id),
            label: ss(&s.label),
            enabled: config::plugin_surface_enabled(&m.id, &s.id),
        })
        .collect();

    let options: Vec<OptionRow> = m
        .option
        .iter()
        .map(|o| OptionRow {
            key: ss(&o.key),
            label: ss(&o.label),
            enabled: config::plugin_option(&m.id, &o.key, o.default),
        })
        .collect();

    PluginRow {
        id: ss(&m.id),
        name: ss(&m.name),
        menu_label: ss(&m.menu_label),
        engine: ss(engine_label(m.engine)),
        enabled: plugin_enabled(m),
        has_ping: m.ping.is_some() || !m.window_ping.is_empty(),
        ping_command: ss(ping_commands_label(m)),
        ping_enabled: config::plugin_ping(&m.id),
        surfaces: ModelRc::from(Rc::new(VecModel::from(surfaces))),
        options: ModelRc::from(Rc::new(VecModel::from(options))),
        // Registry fields start idle on every plain reload — the "no update
        // known" state — and are only ever populated by a successful "Check
        // updates" (`apply_registry_check`) or reset back here by the very
        // next reload after an install/update lands. See the module-level
        // contract in the "Registry" section below: a rebuild here is
        // deliberately *not* preserved across a check, so any other plugin's
        // still-pending update badge goes stale until the next manual check
        // — the same "manual, user-triggered" stance the registry's fetch
        // itself takes.
        current_version: ss(&m.version),
        available_version: ss(""),
        has_local_edits: false,
        update_status: UpdateStatus::Idle,
        update_error: ss(""),
    }
}

/// The manifest `engine` kind, in the manifest's own kebab-case spelling — the
/// label shown faintly next to each plugin in the manager.
fn engine_label(kind: EngineKind) -> &'static str {
    match kind {
        EngineKind::LogFile => "log-file",
        EngineKind::HttpApi => "http-api",
    }
}

/// Build (reset-rel-kind, reset-rel, reset-at, tooltip, time-progress,
/// time-known) for one window. `reset-rel` is the compact countdown
/// ("6d 2h"), non-empty only when `reset-rel-kind` is `Known` — the other
/// two states, which a string sentinel (`"unknown"`/`"due"`) would
/// otherwise have to overload `reset-rel` itself with, are `ResetRelKind`
/// variants instead, constructed here rather than left for
/// `ui/widgets.slint`'s `QuotaBlock` to recover by string comparison.
/// `reset-at` is the absolute clock ("19 Jul 22:18" for weekly, "22:10" for
/// 5h).
fn window_view(
    now: u64,
    used_percent: f64,
    resets_at: Option<u64>,
    window_minutes: Option<u64>,
    weekly: bool,
    name: &str,
) -> (ResetRelKind, String, String, String, f32, bool) {
    use chrono::{Local, TimeZone};

    // Round once and derive the complement — matching `QuotaBlock`'s caption,
    // which does the same. Rounding both sides independently makes a 34.5%
    // reading say "35% used · 66% left" in the tooltip while the caption says
    // "35% / 65% left".
    let used = used_percent.round();
    let left = 100.0 - used;

    let Some(mut target) = resets_at else {
        let tip = format!("{name}\n{used:.0}% used · {left:.0}% left\nno reset time reported");
        return (
            ResetRelKind::Unknown,
            String::new(),
            String::new(),
            tip,
            0.0,
            false,
        );
    };

    let period = window_minutes
        .map(|m| m.saturating_mul(60))
        .filter(|p| *p > 0);
    if let Some(p) = period {
        target = next_reset_after(target, now, p);
    }
    let secs = (target as i64 - now as i64).max(0);

    // `rel` still carries "due" into the tooltip text below whichever way
    // this comes out — only the *structured* `reset-rel` field returned at
    // the bottom is emptied for anything that isn't `Known`.
    let kind = if secs == 0 {
        ResetRelKind::Due
    } else {
        ResetRelKind::Known
    };
    let rel = if secs == 0 {
        "due".to_string()
    } else {
        let d = secs / 86400;
        let h = (secs % 86400) / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        if d > 0 {
            format!("{d}d {h}h")
        } else if h > 0 {
            format!("{h}h {m}m")
        } else if m > 0 {
            format!("{m}m {s:02}s")
        } else {
            format!("{s}s")
        }
    };

    let clock = Local
        .timestamp_opt(target as i64, 0)
        .single()
        .map(|dt| {
            if weekly {
                dt.format("%-d %b %H:%M").to_string()
            } else {
                dt.format("%H:%M").to_string()
            }
        })
        .unwrap_or_default();

    let progress = match period {
        Some(p) if secs > 0 => (1.0 - secs as f64 / p as f64).clamp(0.0, 1.0) as f32,
        _ => 0.0,
    };
    let time_known = period.is_some();

    let mut tooltip = format!("{name}\n{used:.0}% used · {left:.0}% left\nresets in {rel}");
    if !clock.is_empty() {
        tooltip.push_str(&format!(" · {clock}"));
    }
    if time_known {
        tooltip.push_str(&format!(
            "\npace {:+.0} pp (usage − elapsed time)",
            used - progress as f64 * 100.0
        ));
    }
    let reset_rel = match kind {
        ResetRelKind::Known => rel,
        ResetRelKind::Due | ResetRelKind::Unknown => String::new(),
    };
    (kind, reset_rel, clock, tooltip, progress, time_known)
}

// ── Menu-bar title (plain-text fallback) ─────────────────────────────────────

/// What [`menu_bar_title`] answers when nothing is visible — and what
/// [`tray_tooltip`] compares its input against to recognise that same
/// answer. Two spellings of one string would drift into two different
/// strings, so both sides read this.
const EMPTY_MENU_BAR_TITLE: &str = "Tickover";

/// Compact used-quota value, matching every other figure this app shows: the
/// panel's caption, the widget's bar and its number. A trailing `!` is the
/// only severity signal the plain macOS menu-bar title can carry.
fn title_chunk(used: f64) -> String {
    let used = used.clamp(0.0, 100.0).round();
    let critical = if used >= 90.0 { "!" } else { "" };
    format!("{used:02.0}{critical}")
}

/// Compact tray title: used quota for `5h/week` per visible provider. Short
/// labels ("Cx"/"Cl") are always shown, except that the sole visible provider
/// may render bare when it allows it (`bare_when_sole` — a bare "96/80" reads
/// as Codex by convention). This stays within the 25–30 character budget.
fn menu_bar_title(readings: &[ProviderReading]) -> String {
    // Both values are always rendered as `5h/wk`; a missing window shows `--`
    // so the two positions never get confused.
    fn chunk_pair(r: &ProviderReading) -> Option<String> {
        // A reading we could not take is not a reading to print numbers out
        // of. Today no engine produces an error *and* windows, so this only
        // ever short-circuits an already-empty list — but the invariant that
        // makes it safe to skip is nowhere stated, and a future reading that
        // is partly wrong and partly usable would break it. Asking here costs
        // nothing and is the difference between the menu bar agreeing with
        // the panel and quietly contradicting it.
        if r.error.is_some() {
            return None;
        }
        let five = r.primary_window().and_then(|w| w.used_percent);
        let week = r.secondary_window().and_then(|w| w.used_percent);
        if five.is_none() && week.is_none() {
            return None;
        }
        Some(format!(
            "{}/{}",
            five.map(title_chunk).unwrap_or_else(|| "--".into()),
            week.map(title_chunk).unwrap_or_else(|| "--".into()),
        ))
    }

    let visible: Vec<(&ProviderReading, String)> = readings
        .iter()
        .filter(|r| r.in_menu_bar)
        .filter_map(|r| chunk_pair(r).map(|pair| (r, pair)))
        .collect();

    match visible.as_slice() {
        [] => EMPTY_MENU_BAR_TITLE.to_string(),
        [(r, pair)] if r.bare_when_sole => pair.clone(),
        _ => visible
            .iter()
            .map(|(r, pair)| format!("{} {}", r.short, pair))
            .collect::<Vec<_>>()
            .join(" · "),
    }
}

// ── Menu-bar widget (image) with plain-text fallback ─────────────────────────

/// The next occurrence of a reset strictly after `now`, given a window that
/// repeats every `period` seconds. A `target` already past `now` is rolled
/// forward until it is; a `target` equal to `now` still rolls forward one
/// full period rather than being returned as-is.
///
/// Arithmetic rather than a loop, because the numbers are the provider's:
/// a reset timestamp far in the past next to a short window — `reset_at: 1`
/// with a one-minute window, say — is tens of millions of iterations, and both
/// callers run on the UI thread once a second, for every window on screen.
/// Saturating throughout: a period long enough to overflow simply never comes
/// round again, which is the honest answer for it.
fn next_reset_after(target: u64, now: u64, period: u64) -> u64 {
    if target > now || period == 0 {
        return target;
    }
    let missed = (now - target) / period + 1;
    target.saturating_add(missed.saturating_mul(period))
}

/// Elapsed fraction (0..1) of a quota window, for the widget playhead.
fn time_progress(now: u64, resets_at: Option<u64>, window_minutes: Option<u64>) -> Option<f32> {
    let target = resets_at?;
    let period = window_minutes
        .map(|m| m.saturating_mul(60))
        .filter(|p| *p > 0)?;
    let target = next_reset_after(target, now, period);
    let secs = target.saturating_sub(now) as f64;
    Some((1.0 - secs / period as f64).clamp(0.0, 1.0) as f32)
}

/// Widget rows from the readings: every menu-bar provider with data, in order.
fn widget_rows(now: u64, readings: &[ProviderReading]) -> Vec<menubar::ProviderRow> {
    fn stat(now: u64, window: Option<&Window>) -> Option<menubar::WindowStat> {
        let w = window?;
        Some(menubar::WindowStat {
            used_percent: w.used_percent?,
            time_progress: time_progress(now, w.resets_at, w.period_minutes),
        })
    }

    let mut rows = Vec::new();
    // Same rule as `menu_bar_title`'s, for the same reason.
    for r in readings
        .iter()
        .filter(|r| r.in_menu_bar && r.error.is_none())
    {
        let five_hour = stat(now, r.primary_window());
        let weekly = stat(now, r.secondary_window());
        if five_hour.is_some() || weekly.is_some() {
            rows.push(menubar::ProviderRow {
                label: r.short.clone(),
                five_hour,
                weekly,
            });
        }
    }
    rows
}

/// Menu-bar theme: `TICKOVER_THEME=light|dark` overrides (screenshots),
/// otherwise the system appearance.
/// How long [`menu_theme_dark`] trusts its last poll of
/// `platform::system_dark_theme` before asking the OS again. Bounded
/// staleness rather than a permanent cache (unlike `TICKOVER_THEME`/
/// `TICKOVER_DEMO_ACCOUNT` below, resolved once for the whole process): a
/// switch in System Settings can happen at any moment during a real run, and
/// the tray still has to notice it, just not on every single tick.
const THEME_POLL_TTL: Duration = Duration::from_secs(5);

/// Reuse `poll`'s last answer until `ttl` has elapsed since it was called,
/// then call it again — `menu_theme_dark`'s use below wraps a real
/// ObjC/Win32 call that `sync_tray_indicator` would otherwise pay for once a
/// second, on every tick, regardless of whether the OS answer has moved.
/// `now` is taken rather than read internally so a test can drive the clock
/// without waiting on a real one or replacing `platform::system_dark_theme`.
fn ttl_cached<T: Copy>(
    cache: &Cell<Option<(Instant, T)>>,
    ttl: Duration,
    now: Instant,
    poll: impl FnOnce() -> T,
) -> T {
    if let Some((at, value)) = cache.get() {
        if now.saturating_duration_since(at) < ttl {
            return value;
        }
    }
    let value = poll();
    cache.set(Some((now, value)));
    value
}

fn menu_theme_dark() -> bool {
    // Resolved once per process: a screenshot stand's environment cannot
    // change while it runs, so unlike the OS poll below this never needs a
    // second look.
    static THEME_OVERRIDE: OnceLock<Option<bool>> = OnceLock::new();
    let override_dark =
        *THEME_OVERRIDE.get_or_init(|| match std::env::var("TICKOVER_THEME").ok().as_deref() {
            Some("light") => Some(false),
            Some("dark") => Some(true),
            _ => None,
        });
    match override_dark {
        Some(dark) => dark,
        None => {
            thread_local! {
                static POLLED: Cell<Option<(Instant, bool)>> = const { Cell::new(None) };
            }
            POLLED.with(|c| {
                ttl_cached(
                    c,
                    THEME_POLL_TTL,
                    Instant::now(),
                    platform::system_dark_theme,
                )
            })
        }
    }
}

/// The tooltip shown on hovering the tray icon, built from `figures` —
/// [`menu_bar_title`]'s own answer — rather than reading `readings` and
/// calling it again: [`sync_tray_indicator_from`] already has it computed by
/// the time this runs, and needs it again itself for the text-title fallback
/// right after.
///
/// Windows has no title beside a notification-area icon, so the compact
/// figures the menu-bar pill carries in its own image have nowhere to go
/// there — except here, where hovering has always been how a tray icon says
/// more than its 16 pixels can. macOS gets the same string for the same
/// reason it is worth having at all: the pill states used-% and nothing else,
/// and the tooltip is the one place the app's own name still appears.
fn tray_tooltip(figures: &str) -> String {
    // `menu_bar_title`'s own "nothing to report" answer. Repeating it after
    // the name would read as a second, emptier label.
    if figures == EMPTY_MENU_BAR_TITLE {
        "Tickover".to_string()
    } else {
        format!("Tickover\n{figures}")
    }
}

/// Sync the tray to the current state: rendered widget image when enabled and
/// data is present; compact text title when the widget can't render; plain
/// template glyph otherwise. `last_key` suppresses redundant native calls.
fn sync_tray_indicator(
    tray: &TraySlot,
    enabled: bool,
    plugins: &[PluginManifest],
    cache: &PluginCache,
    last_key: &Rc<Cell<Option<u64>>>,
) {
    let readings = readings(plugins, &cache.borrow());
    sync_tray_indicator_from(tray, enabled, &readings, last_key);
}

/// [`sync_tray_indicator`]'s body, taking readings already built. See
/// [`refresh_model_from`]'s own doc — the one-second tick shares one
/// `readings()` between this, that, and its ping loop.
fn sync_tray_indicator_from(
    tray: &TraySlot,
    enabled: bool,
    readings: &[ProviderReading],
    last_key: &Rc<Cell<Option<u64>>>,
) {
    let Some(tray) = tray.borrow().as_ref().cloned() else {
        return;
    };
    let now = now_unix();

    let widget = if enabled {
        let rows = widget_rows(now, readings);
        if rows.is_empty() {
            None
        } else {
            let dark = menu_theme_dark();
            Some((rows, dark))
        }
    } else {
        None
    };

    let figures = menu_bar_title(readings);
    let tooltip = tray_tooltip(&figures);
    let key = tray_indicator_key(&widget, enabled, &tooltip);
    if last_key.get() == Some(key) {
        return;
    }
    // Set once here, ahead of the three branches below, rather than once in
    // each: whichever of them runs — a redrawn icon, the fallback text
    // title, or the disabled/no-data glyph — the tooltip needs the same
    // figures either way, and `key` already folds this string in on its own
    // (see `tray_indicator_key`'s own doc), so a change here that never
    // moves the widget's own rendered bits still has to reach the tray.
    let _ = tray.set_tooltip(Some(&tooltip));

    if let Some((rows, dark)) = widget {
        // Two shapes of the same reading, because the two trays are not the
        // same shape. macOS lets a status item carry a wide image in place of
        // its title, which is what the pill is; Windows draws a small square
        // and has no title at all, so it gets `render_badge` — the pill's
        // bars without its text, the text having moved to the tooltip.
        #[cfg(target_os = "windows")]
        let rendered = menubar::render_badge(&rows, dark, tray_badge_px());
        #[cfg(not(target_os = "windows"))]
        let rendered = menubar::render(&rows, dark, 2.0);

        if let Some(img) = rendered {
            let (w, h) = img.dimensions();
            if let Ok(icon) = tray_icon::Icon::from_rgba(img.into_raw(), w, h) {
                let _ = tray.set_icon(Some(icon));
                tray.set_icon_as_template(false);
                tray.set_title(Some(""));
                last_key.set(Some(key));
                return;
            }
        }
        // Fallback: template glyph + compact text title. Nothing renders it
        // on Windows (`set_title` is macOS-only in `tray-icon`), but the
        // tooltip above already carries the same figures there.
        if let Some(icon) = load_tray_icon() {
            let _ = tray.set_icon(Some(icon));
        }
        tray.set_icon_as_template(cfg!(target_os = "macos"));
        tray.set_title(Some(figures));
        last_key.set(Some(key));
        return;
    }

    // Disabled (or no data yet): plain template glyph, no text.
    if let Some(icon) = load_tray_icon() {
        let _ = tray.set_icon(Some(icon));
    }
    tray.set_icon_as_template(cfg!(target_os = "macos"));
    tray.set_title(Some(""));
    last_key.set(Some(key));
}

/// [`sync_tray_indicator_from`]'s own change-detection key, folded into a
/// single `u64` rather than a `String`: a leading discriminant, mirroring
/// what a derived `Hash` impl on an enum would produce, tells the
/// disabled/empty/rendered shapes apart before [`menubar::cache_key`]'s own
/// bits (only present for the rendered shape) get mixed in, then `tooltip`
/// itself. Hashed unconditionally rather than folded in only alongside
/// `cache_key`: the two disabled/no-data shapes below never hash
/// `cache_key` at all, so for either of them `tooltip` is the only thing
/// that can still tell two ticks apart.
fn tray_indicator_key(
    widget: &Option<(Vec<menubar::ProviderRow>, bool)>,
    enabled: bool,
    tooltip: &str,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match widget {
        Some((rows, dark)) => {
            0u8.hash(&mut h);
            menubar::cache_key(rows, *dark).hash(&mut h);
        }
        None if enabled => 1u8.hash(&mut h),
        None => 2u8.hash(&mut h),
    }
    tooltip.hash(&mut h);
    // The badge is drawn at `tray_badge_px()` — a metric that changes with
    // the display's DPI — so a monitor move or a scale change has to turn
    // this key or the tray keeps showing a badge rendered for the old pixel
    // size until some percentage happens to move. macOS draws through a
    // template image the system resamples itself; there is no badge metric
    // to key on there.
    #[cfg(target_os = "windows")]
    tray_badge_px().hash(&mut h);
    h.finish()
}

/// Edge, in real pixels, of the badge handed to the notification area.
///
/// Asked of the system rather than fixed, because whatever else is handed
/// over gets *resampled* — and the badge is a stack of 2px bars separated by
/// 1px gaps, which is exactly the kind of picture that resampling turns to
/// mush. Rendering at 32 and letting Windows halve it was tried here and
/// looked it: the bars blurred into each other and the grouping that
/// separates one provider from the next stopped reading at all. Drawn at the
/// size it will be shown at, every bar lands on whole pixels.
///
/// `SM_CXSMICON` is the small-icon metric the notification area uses, already
/// scaled for the display (16 at 100%, 24 at 150%, 32 at 200%). A zero or
/// nonsense answer falls back to 16, the metric's own default.
#[cfg(target_os = "windows")]
fn tray_badge_px() -> u32 {
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSMICON};
    let px = unsafe { GetSystemMetrics(SM_CXSMICON) };
    if (8..=64).contains(&px) {
        px as u32
    } else {
        16
    }
}

// ── Popover chrome ───────────────────────────────────────────────────────────

/// How long a status-item click stays responsible for the activation it
/// causes. Long enough to cover the gap between the click and the app becoming
/// frontmost (both are delivered on the main thread, so this is scheduling
/// latency, not user time); short enough that a Dock click a moment later is
/// still a Dock click.
const TRAY_CLICK_OWNS_ACTIVATION: Duration = Duration::from_millis(600);

/// Whether an activation edge is the tail of a status-item click rather than a
/// Dock click of its own. `Instant` is monotonic, so `now` can never precede
/// `at` here and `saturating_duration_since` never actually saturates — it is
/// defensive against the type system, not against a real backward jump (one
/// would in any case read as *the tray's*, `Duration::ZERO` being well under
/// `TRAY_CLICK_OWNS_ACTIVATION`, not the other way around).
fn activation_owned_by_tray(tray_click_at: Option<Instant>, now: Instant) -> bool {
    tray_click_at.is_some_and(|at| now.saturating_duration_since(at) < TRAY_CLICK_OWNS_ACTIVATION)
}

/// One dock-reopen tick's rising edge, folded together with the cell it reads
/// and updates.
///
/// `replace` has to run on *every* call regardless of `active`, not only the
/// ones where the rest of the expression goes on to look at `was` — an `&&`
/// short-circuiting past it on a `false` tick leaves the cell stuck at
/// whatever it last held, so a later `true` tick can never tell it apart from
/// one that follows another `true`, and the edge it is meant to catch stops
/// firing for the rest of the run. Taking `&Cell<bool>` rather than a plain
/// `bool` in and out is what lets a test drive several ticks over the same
/// cell the way the timer below does, and would have caught exactly that.
fn dock_activation_edge(was_active: &Cell<bool>, active: bool, by_tray: bool) -> bool {
    let was = was_active.replace(active);
    active && !was && !by_tray
}

/// Whether a status-item click is the tail of an activation that already
/// opened the panel — the same gesture, seen from the other side.
///
/// Clicking the item activates the app, and the reopen tick can observe that
/// activation before the click's own event reaches the drain — activation
/// posts at press time while the click event lands on release. The edge
/// opens the panel and marks `opened_by_activation_at`; when the click then
/// drains, toggling on sight would undo the open the user just asked for,
/// so it is absorbed instead.
///
/// Two ways to tell, same shape as `tray_click_dismissed_panel`:
///
/// * The release lands inside `TRAY_CLICK_OWNS_ACTIVATION` of the edge —
///   the plain window, which answers for most gestures and is also the
///   accepted cost: an *unrelated* activation (Cmd-Tab) inside that window
///   can absorb a following click, one missed toggle that the next click
///   settles.
/// * `press_at` pairs the mark causally: the edge must sit at or before
///   this gesture's drained `Down`, within `PRESS_DRAIN_SLACK`. The
///   ordering is load-bearing, not just the distance: a mark stamped
///   *after* the `Down` drained cannot be this press's activation — had the
///   press caused it, the `Down` would have marked `tray_click_at` first
///   and `by_tray` would have suppressed the edge entirely. This is the arm
///   that keeps held presses working — a release any number of seconds
///   past the window still absorbs the edge its own press caused.
///
/// This is the backstop, not the primary fix: marking `tray_click_at` on the
/// `Down` already suppresses the edge from the press, so the ordering this
/// covers — the edge observed before the `Down` itself drained — should be
/// down to what one event-loop pass can interleave.
fn click_absorbed_by_its_activation(
    opened_at: Option<Instant>,
    press_at: Option<Instant>,
    now: Instant,
) -> bool {
    opened_at.is_some_and(|at| {
        now.saturating_duration_since(at) < TRAY_CLICK_OWNS_ACTIVATION
            || press_at.is_some_and(|press| {
                at <= press && press.saturating_duration_since(at) <= PRESS_DRAIN_SLACK
            })
    })
}

/// Whether this platform delivers the focus loss a status-item click causes
/// *before* the click itself.
///
/// Windows does — measured there, and the reason the window below exists. macOS
/// does not, and the evidence is this app's own history: the click handler has
/// always read `is_visible()` and hidden an open panel on that branch, and the
/// panel has closed on a second click for as long as it has been in daily use.
/// Were the hide arriving first, `is_visible()` would have been false every
/// time and the item could only ever have opened the panel.
///
/// It matters because the mark is set by *any* focus loss — clicking another
/// app, or the desktop, or the window that takes focus at launch. Off Windows
/// that turns a legitimate open into a swallowed click whenever one follows a
/// dismissal inside the window below, and buys nothing in return.
const TRAY_CLICK_CAN_ARRIVE_AFTER_ITS_OWN_DISMISSAL: bool = cfg!(target_os = "windows");

/// How long after hiding on focus loss a status-item click still counts as
/// the thing that caused it — the fallback answer when the gesture's `Down`
/// was never seen and there is no `press_at` to reason causally from.
///
/// Only has to cover the gap between the press taking focus off the panel and
/// the click being delivered — both on the same thread, so this is scheduling
/// latency. Short enough that going away, clicking something else, and coming
/// back to the item is an ordinary open.
const TRAY_CLICK_DISMISS_WINDOW: Duration = Duration::from_millis(500);

/// How far apart this gesture's `Down` mark and a causally-paired mark may
/// sit and still belong to the same gesture — a *drain-latency* bound,
/// shared by the dismissed and absorbed checks.
///
/// `hidden_by_focus_at` and `opened_by_activation_at` are stamped when their
/// handlers run on the main loop; the `Down` mark is stamped when its event
/// drains there too. The gap between a cause and its drained `Down` is
/// therefore pure scheduling latency: a tick or two, plus jitter — two
/// hundred milliseconds covers it with room to spare. What it must *not*
/// cover is the gap between two different user actions — a hide or an
/// activation from an unrelated click sits a quarter-second or more away —
/// which is why this stays a latency bound and not a gesture one.
const PRESS_DRAIN_SLACK: Duration = Duration::from_millis(200);

/// Whether a mark sits within `PRESS_DRAIN_SLACK` of this gesture's `Down`
/// mark, in either direction — the causal-pairing test for the *dismissed*
/// check.
///
/// The focus-loss hide and the `Down` drain are two callbacks on the same
/// main loop: under load either can run after the other, so pairing allows
/// the mark on both sides of the press. What it does not do is reach
/// further than the slack either way — a hide from an unrelated click,
/// earlier or later, is never this gesture's.
fn mark_pairs_with_press(at: Instant, press: Instant) -> bool {
    if at <= press {
        press.saturating_duration_since(at) <= PRESS_DRAIN_SLACK
    } else {
        at.saturating_duration_since(press) <= PRESS_DRAIN_SLACK
    }
}

/// Whether a status-item click has already had its effect — closing the panel
/// — before it arrived.
///
/// Clicking the item while the panel is open never reaches the click handler
/// with the panel still open. Pressing anywhere outside the card takes focus
/// away from it, the focus-loss handler hides it, and only then is the tray
/// click delivered; `is_visible()` says false by that point. Read literally,
/// that is "closed, so open it" — so the panel the user just dismissed flicks
/// straight back, and the item only ever opens, never closes. Measured here:
/// two clicks in a row both logged `visible=false`.
///
/// Two ways to tell, depending on what the gesture left behind:
///
/// * The release lands inside `TRAY_CLICK_DISMISS_WINDOW` of the hide — the
///   window this always used, kept as the base case. Its known price stands:
///   the mark is armed by *any* focus loss, so a click inside the window of
///   an unrelated dismissal is swallowed (Windows only — the caller gates
///   the whole thing behind `TRAY_CLICK_CAN_ARRIVE_AFTER_ITS_OWN_DISMISSAL`).
/// * `press_at` pairs the hide causally: it happened at or after this
///   gesture's press (within `PRESS_DRAIN_SLACK` of drain latency). This is
///   the arm that keeps held presses working — a hide the press caused is
///   still its dismissal however many seconds later the release arrives,
///   which the fixed window cannot say.
fn tray_click_dismissed_panel(
    hidden_by_focus_at: Option<Instant>,
    press_at: Option<Instant>,
    now: Instant,
) -> bool {
    hidden_by_focus_at.is_some_and(|at| {
        now.saturating_duration_since(at) < TRAY_CLICK_DISMISS_WINDOW
            || press_at.is_some_and(|press| mark_pairs_with_press(at, press))
    })
}

/// Where the dock-mode panel should end up after one poll tick.
///
/// `clicks` is how many Dock-icon reopen events arrived since the last tick and
/// `became_active` whether the app went frontmost during it. Both can be true
/// at once, and the events' relative order is not recoverable, so the tick is
/// resolved as a net effect rather than replayed.
///
/// Activation means "show me the panel", not "toggle": a Dock click on a
/// background app, or a Cmd-Tab (which sends no reopen event at all), should
/// never dismiss what the user just asked to see. So activation pins the target
/// to visible and consumes the click that caused it; every remaining click is a
/// toggle, and an even number of them cancels out.
fn panel_target_visibility(became_active: bool, clicks: usize, visible: bool) -> bool {
    let (base, toggles) = if became_active {
        (true, clicks.saturating_sub(1))
    } else {
        (visible, clicks)
    };
    base != (toggles % 2 == 1)
}

/// Fit the provider list's height budget to the monitor the panel will sit
/// on — the anchor's, not the window's: on a cross-screen move the window is
/// still *leaving* its old monitor when this runs.
///
/// The cap cannot live in the UI as a constant: sized for one display it
/// still overflows the same display at another scaling, and once the window
/// extends past the screen the Flickable believes its whole viewport is
/// visible, so the overflow cannot even be scrolled to. Measured per show —
/// the window can move between monitors, and the ACTIVITY strip can appear
/// or hide while the panel is open.
fn sync_providers_cap(app: &AppWindow, anchor: &Anchor) {
    let mut cap = 620.0_f32;
    // The anchor's own monitor first — placement is about to move the window
    // there — else the monitor the window is on, else the primary.
    let logical_h = target_monitor(app, sanitize_anchor(app, *anchor.borrow()))
        .map(|((_, _, _, h), scale)| h / scale);
    if let Some(logical_h) = logical_h {
        // Leave room for the chrome around the list (~100: paddings, header,
        // hairline) plus the menu bar / taskbar and the anchor gap the
        // popover hangs off (~50). The ACTIVITY strip sits below the list
        // and is not part of the cap, so a visible one takes its own ~240
        // off the list's budget — otherwise the strip pushes the card's
        // bottom edge off the screen.
        let activity = if app.get_activity().visible {
            240.0
        } else {
            0.0
        };
        cap = ((logical_h - 150.0 - activity) as f32).clamp(160.0, 620.0);
    }
    app.set_providers_cap(cap);
}

/// What asked for the panel — which decides whether showing it also moves it.
///
/// Only dock mode makes the distinction. There the window is an ordinary one
/// the user can drag, so a show that re-places it would throw away wherever
/// they left it. A click on the status item is the one show that names a
/// place: the panel belongs under the icon that was clicked, draggable or not.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shown {
    /// The status item in the menu bar was clicked.
    ByTrayClick,
    /// First launch, a second launch's note, or a Dock reopen — none of which
    /// point at a spot on screen.
    ByAnythingElse,
}

/// Whether this presentation places the window.
///
/// Outside dock mode the panel is a transient flyout that always hangs off the
/// status item, so it is placed every time. Inside dock mode it is placed once
/// — a window with no position is worse than one in the wrong place — and
/// after that only a tray click moves it.
fn popover_moves(dock_mode: bool, placed_before: bool, shown: Shown) -> bool {
    !dock_mode || !placed_before || shown == Shown::ByTrayClick
}

/// Show the panel and place it if this presentation's cause is one that
/// places windows (see [`position_popover`] for the rules, and for the
/// deferred placement a still-unrealized window takes).
fn present_popover(
    app: &AppWindow,
    anchor: &Anchor,
    shown_at: &Rc<Cell<Instant>>,
    pending: &Rc<Cell<Option<PendingPosition>>>,
    shown: Shown,
) {
    // A settling re-arm belongs to the presentation that landed it — this
    // presentation owns the slot now. A non-settling deferral is a
    // presentation still waiting on its first size: leave it for
    // `position_popover_impl`'s click-priority merge to arbitrate, or an
    // ambient show racing into the realize gap would destroy an unanswered
    // `ByTrayClick` request — the anchor the whole replay exists for.
    if matches!(pending.get(), Some(PendingPosition { settling: true, .. })) {
        pending.set(None);
    }
    // A new popover presentation always starts on the gauges, not a stale modal.
    app.set_settings_open(false);
    // Nor a stale tooltip. A bubble raised by hovering a bar has no leave
    // event coming once the panel is dismissed out from under the pointer, so
    // without this it is what greets the next presentation.
    app.set_tip(BarTip::default());
    // Cap before placing: it is measured on the anchor's monitor, and the
    // height the placement math then reads is the cap-applied one — syncing
    // after would leave a just-shrunk card floating off a taskbar anchor.
    sync_providers_cap(app, anchor);
    // Position while still hidden: a hidden winit window keeps its old spot
    // and takes `set_position` fine, so showing first would flash the panel
    // where it last was and visibly jump to the anchor. A window that does
    // not exist yet (size 0×0) still defers through `pending` — its first
    // placement lands on a `Resized` replay like before.
    let moved = position_popover(app, anchor, pending, shown);
    let _ = app.window().show();
    // Showing discards the backend's record of a pending repaint, and the
    // model refresh that preceded it has already spent the one change
    // notification the renderer sends per frame it draws. Measured: a window
    // re-shown after `hide()` then stops repainting — the model keeps
    // advancing, the frame on screen does not — until something asks for a
    // frame. Ask here, so the first frame is the refreshed one.
    app.window().request_redraw();
    // "Leave a parked window parked" is only a courtesy while the parking
    // spot is reachable — a dock-mode window last left on a monitor that has
    // since gone away (or under a resolution change) is a window nobody can
    // reach. A show that did not move it recovers that: back onto a screen
    // it goes, anchor or no.
    if !moved && window_off_screen(app) {
        position_popover_forced(app, anchor, pending, shown);
    }
    shown_at.set(Instant::now());

    use slint::winit_030::{winit, WinitWindowAccessor};
    // A tray popover is transient and dismisses on focus loss, so floating
    // above everything is what makes it feel attached to the menu bar. The
    // dock-mode window is neither: it stays open on focus loss, so the same
    // level would leave it covering every other app until it is toggled off.
    let level = if platform::dock_mode() {
        winit::window::WindowLevel::Normal
    } else {
        winit::window::WindowLevel::AlwaysOnTop
    };
    app.window().with_winit_window(|w: &winit::window::Window| {
        w.set_window_level(level);
        w.focus_window();
    });
    platform::activate_app();
}

/// A screen the popover has to stay inside: `(x, y, width, height)` in
/// physical pixels, the same space the tray event's rect and `set_position`
/// already speak.
type ScreenRect = (f64, f64, f64, f64);

/// A deferred placement is a request made by a presentation that found the
/// window still 0×0; its `Resized` reply lands within a frame or two. One
/// that is still unanswered after this long belongs to a window that was
/// never realized at all — replaying it on whatever resize next comes along
/// would move a parked window for a cause nobody remembers. The exception a
/// stale request still gets: a window nothing has ever placed. *Settling*
/// requests are exempt: they belong to a window that is already visible and
/// still converging, so they live until the presentation ends (hide, drag,
/// or the next `present_popover`) rather than on a clock.
const PENDING_POSITION_TTL: Duration = Duration::from_secs(2);

/// One deferred placement request. `settling` distinguishes the two kinds:
/// a fresh request a still-0×0 window could not yet place, versus one a
/// landed placement re-armed so the `Resized` the cap sync and platform
/// layout still owe re-places against the real size. Settling replays
/// bypass the dock-mode parking courtesy — they are the same presentation
/// converging, not a new one.
#[derive(Clone, Copy)]
struct PendingPosition {
    at: Instant,
    shown: Shown,
    settling: bool,
}

/// Replay the placement a presentation deferred while the window was 0×0 —
/// called from the `Resized` hook, and once more a turn later when the hook
/// ran ahead of the backend's own size update. Also where the *settling*
/// re-arms land: each landed placement leaves the request armed one more
/// window so the `Resized` produced by the cap sync and the platform's own
/// layout re-places against whatever size actually materialized.
fn replay_pending_position(ctx: &Ctx) {
    use slint::winit_030::WinitWindowAccessor;
    let Some(PendingPosition {
        at,
        shown,
        settling,
    }) = ctx.pending_position.take()
    else {
        return;
    };
    let Some(app) = ctx.weak.upgrade() else {
        return;
    };
    // Hidden between request and replay: that presentation ended before the
    // window existed — moving it now would also lie about PLACED. A
    // non-settling deferral past the TTL is stale — unless the window was
    // never placed at all, where the WM-default spot it sits on is the very
    // bug this replay exists to undo. A settling request belongs to the
    // still-visible window it is converging — late resizes (a slow first
    // fetch growing the card, an activity-strip toggle) are exactly what it
    // exists for, so while the window stays visible it stays owed; hide,
    // drag, and the next presentation all clear it.
    let usable = app.window().is_visible()
        && (settling || at.elapsed() <= PENDING_POSITION_TTL || !popover_placed());
    if !usable {
        return;
    }
    // Cap first, on the anchor's monitor: the height the placement reads is
    // the cap-applied one.
    sync_providers_cap(&app, &ctx.anchor);
    // A settling request already landed once — it replays to re-place
    // against the size the cap and platform layout actually produced, so it
    // bypasses the parking courtesy that would refuse it as a repeat.
    let mut landed = if settling {
        position_popover_forced(&app, &ctx.anchor, &ctx.pending_position, shown)
    } else {
        position_popover(&app, &ctx.anchor, &ctx.pending_position, shown)
    };
    // The same recovery present_popover owes a refused move — a parked
    // window on a monitor that is gone does not become reachable just
    // because its real size arrived late.
    if !landed && window_off_screen(&app) {
        landed = position_popover_forced(&app, &ctx.anchor, &ctx.pending_position, shown);
    }
    // The presentation's focus call raced the realization too — repeat it
    // once, on the first landing only: settle replays refocusing on every
    // resize would fight the user for the key window.
    if landed && !settling {
        app.window().with_winit_window(|w| w.focus_window());
    }
}

/// Gap between the status item and the card hanging off it.
const POPOVER_GAP: f64 = 6.0;
/// Closest the card is allowed to sit to a screen edge.
const POPOVER_MARGIN: f64 = 8.0;

/// Where a popover of `win_w` × `win_h` belongs against its status item.
///
/// Which *side* of the item the card hangs off cannot be assumed. macOS keeps
/// the menu bar at the top of the screen, so underneath is the only
/// arrangement that reads right there — and that is what this used to do
/// unconditionally. Windows puts the notification area in the taskbar, which
/// sits at the bottom by default: hanging the card underneath drops it off
/// the screen, and the quota numbers this app exists to show are precisely
/// the part that ends up cut off (observed here — a 339px card placed at
/// y=1261 on a 1440px screen, with everything below the Codex row past the
/// edge). So the side is read off where the item actually is, which also
/// covers a taskbar moved to the top, and the horizontal clamp covers one
/// moved to a side.
///
/// Everything is physical pixels.
fn popover_origin(
    anchor: Option<(f64, f64, f64, f64)>,
    (win_w, win_h): (f64, f64),
    screen: ScreenRect,
    scale: f64,
) -> (f64, f64) {
    let (sx, sy, sw, sh) = screen;
    let gap = POPOVER_GAP * scale;
    let margin = POPOVER_MARGIN * scale;

    let Some((ax, ay, aw, ah)) = anchor else {
        // Nothing to hang off: a snapshot run, or dock mode's one placement
        // before the user has moved the window themselves. Still held inside
        // the screen — the offsets below are an opening position, not a
        // promise that the card fits to the right of and beneath them, and a
        // display smaller than the card would otherwise start it off the edge
        // with no anchor to pull it back.
        return (
            clamp_onto(sx + 240.0 * scale, win_w, sx, sw, margin),
            clamp_onto(sy + 48.0 * scale, win_h, sy, sh, margin),
        );
    };

    let below = ay + ah + gap;
    let above = ay - win_h - gap;
    let y = if below + win_h + margin <= sy + sh {
        below
    } else if above >= sy + margin {
        above
    } else {
        // A screen shorter than the card, on either side of the item. Sit as
        // high as the margin allows and let the provider list scroll the rest
        // — `sync_providers_cap` sizes that budget against this same screen.
        sy + margin
    };

    // Centred on the item, then pulled back inside the screen.
    (
        clamp_onto(ax + aw / 2.0 - win_w / 2.0, win_w, sx, sw, margin),
        y,
    )
}

/// Hold one axis of the card inside one axis of the screen.
///
/// `max` on the upper bound rather than a bare `clamp`, because a card longer
/// than the screen would otherwise give `clamp` an inverted range and panic —
/// which is reachable: `sync_providers_cap` bounds the provider list, not the
/// chrome around it, and a small enough display can be shorter than what is
/// left. Such a card starts at the margin and runs past the far edge, which is
/// the same thing the fallback above settles for and the list scrolls.
fn clamp_onto(pos: f64, len: f64, screen_pos: f64, screen_len: f64, margin: f64) -> f64 {
    let lo = screen_pos + margin;
    pos.clamp(lo, (screen_pos + screen_len - len - margin).max(lo))
}

/// Whether `(cx, cy)` — physical pixels — lands inside a screen rect.
fn rect_contains((x, y, w, h): ScreenRect, (cx, cy): (f64, f64)) -> bool {
    cx >= x && cx < x + w && cy >= y && cy < y + h
}

/// Every monitor's `(rect, scale_factor)`, in the same physical-pixel space
/// as the tray event's rect. Empty while the winit window is still
/// unrealized — [`sync_providers_cap`] reaches that state before `show()`
/// and takes the default cap for it — or on a platform that cannot name
/// monitors at all.
fn monitors(app: &AppWindow) -> Vec<(ScreenRect, f64)> {
    use slint::winit_030::{winit, WinitWindowAccessor};
    let mut out = Vec::new();
    app.window().with_winit_window(|w: &winit::window::Window| {
        out = w
            .available_monitors()
            .map(|m| {
                let (p, s) = (m.position(), m.size());
                (
                    (p.x as f64, p.y as f64, s.width as f64, s.height as f64),
                    m.scale_factor(),
                )
            })
            .collect();
    });
    out
}

/// Drop a status-item rect that names no real screen location.
///
/// The macOS status item reports `(0, screen_height)` — its window's frame
/// before the bar has laid it out — for a moment after creation, and a click
/// landing in that window anchors the card to a point *below* every monitor:
/// `popover_origin` then picks the "above" side and the panel opens at the
/// bottom-left of the screen, exactly the misplaced spot reported. An anchor
/// whose centre is inside no monitor is not an anchor at all — better the
/// anchorless fallback position than a corner case off a phantom rect. That
/// is also the answer while no monitor is enumerable yet: keeping an
/// unverifiable rect would re-admit the phantom.
fn sanitize_anchor(
    app: &AppWindow,
    anchor: Option<(f64, f64, f64, f64)>,
) -> Option<(f64, f64, f64, f64)> {
    let (ax, ay, aw, ah) = anchor?;
    let mons = monitors(app);
    let rects: Vec<ScreenRect> = mons.iter().map(|m| m.0).collect();
    if anchor_on_a_monitor((ax, ay, aw, ah), &rects) {
        anchor
    } else {
        None
    }
}

/// The centre test [`sanitize_anchor`] runs: an anchor counts only while its
/// centre lands inside some known monitor's rect.
fn anchor_on_a_monitor((ax, ay, aw, ah): (f64, f64, f64, f64), mons: &[ScreenRect]) -> bool {
    let centre = (ax + aw / 2.0, ay + ah / 2.0);
    mons.iter().any(|m| rect_contains(*m, centre))
}

/// The monitor the popover will sit on, as `(rect, scale_factor)` — the
/// same physical-pixel space [`monitors`] reports in.
///
/// Deliberately not `current_monitor()` first: that answers where the
/// *window* is, which on every show after the first is the screen the
/// popover is about to leave when the tray lives on another one. The
/// item's own centre picks the right screen directly; `current`/`primary`
/// is only the fallback for an anchorless present. `None` when winit can
/// name no monitor at all, which [`position_popover`] reads as "don't
/// constrain". Returning the scale too lets callers measure — and scale
/// the gap/margin constants — against the monitor being placed *onto*,
/// not the one being left.
fn target_monitor(
    app: &AppWindow,
    anchor: Option<(f64, f64, f64, f64)>,
) -> Option<(ScreenRect, f64)> {
    use slint::winit_030::{winit, WinitWindowAccessor};
    fn pair(m: &winit::monitor::MonitorHandle) -> (ScreenRect, f64) {
        let (p, s) = (m.position(), m.size());
        (
            (p.x as f64, p.y as f64, s.width as f64, s.height as f64),
            m.scale_factor(),
        )
    }
    let mut found = None;
    app.window().with_winit_window(|w: &winit::window::Window| {
        if let Some((ax, ay, aw, ah)) = anchor {
            let (cx, cy) = (ax + aw / 2.0, ay + ah / 2.0);
            found = w
                .available_monitors()
                .find(|m| {
                    let ((x, y, mw, mh), _) = pair(m);
                    cx >= x && cx < x + mw && cy >= y && cy < y + mh
                })
                .map(|m| pair(&m));
        }
        if found.is_none() {
            found = w
                .current_monitor()
                .or_else(|| w.primary_monitor())
                .map(|m| pair(&m));
        }
    });
    found
}

/// Returns whether the window was actually moved — `popover_moves` can say
/// no, and only the caller who asked for a placement (or compensates for
/// one that landed on a stale anchor) needs the answer.
///
/// A presentation can arrive before winit has realized the window:
/// `window().size()` then reads 0×0, `available_monitors()` is empty, and
/// `set_position` lands on a frame that does not exist yet — the window
/// ends up wherever the window manager defaults to rather than where this
/// computed. That case is deferred: `pending` takes the request and the
/// first `Resized` event replays it once the size is real.
fn position_popover(
    app: &AppWindow,
    anchor: &Anchor,
    pending: &Rc<Cell<Option<PendingPosition>>>,
    shown: Shown,
) -> bool {
    position_popover_impl(app, anchor, pending, shown, false)
}

/// [`position_popover`] without the dock-mode parking courtesy — for a show
/// that found the parked window entirely off-screen.
fn position_popover_forced(
    app: &AppWindow,
    anchor: &Anchor,
    pending: &Rc<Cell<Option<PendingPosition>>>,
    shown: Shown,
) -> bool {
    position_popover_impl(app, anchor, pending, shown, true)
}

thread_local! {
    /// Whether a placement has actually landed this run — read by the
    /// dock-mode parking courtesy in [`popover_moves`] callers and by the
    /// deferred-placement replay, for which a never-placed window overrides
    /// the stale-request TTL (an unplaced panel parked at a window-manager
    /// default is exactly the bug the deferral exists to undo).
    static POPOVER_PLACED: Cell<bool> = const { Cell::new(false) };
}

/// macOS: winit's `Window::is_maximized()` reaches `is_zoomed()`, which —
/// because `isZoomed` does not answer for borderless windows — *temporarily
/// swaps the window's styleMask to `Titled | Resizable`* and then restores
/// it (winit#4071, still open upstream). Slint's `window_state_event` calls
/// `is_maximized()` on every `Resized`, and content growth resizes this
/// window whenever usage data lands. While the mask is titled the frame
/// keeps the *content* pinned and grows a title-bar's height upward; if
/// that frame would dip under the menu bar, `constrainFrameRect` clamps it —
/// and when the mask is restored the window keeps the pushed-down position.
/// Net effect, repeated per resize: the popover visibly jumps ~30px down
/// some time after it opened, which is exactly the reported bug.
///
/// The probe always writes the same verbatim mask — `Titled | Resizable` —
/// and a borderless popover is never legitimately zoomed, so the fix is
/// surgical: a `class_addMethod` override of `setStyleMask:` on `WinitWindow`
/// itself, swallowing exactly that mask while the window is borderless. The
/// probe then reads `isZoomed` on the still-borderless window (false — the
/// correct answer), restores the current mask (a harmless no-op write), and
/// nothing ever moves. A class-level override — not an `object_setClass`
/// instance swizzle — so AppKit's own isa-swizzling (KVO notification
/// subclasses) is left alone; an instance reclass on an AppKit-swizzled
/// window collapsed this window to 0×0 and crashed appearance lookups.
#[cfg(target_os = "macos")]
mod mask_shield {
    use objc::runtime::{class_addMethod, Class, Object, Sel};
    use objc::{msg_send, sel, sel_impl};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// `NSUInteger` — the ObjC `styleMask`/`setStyleMask:` argument type.
    type ULong = usize;
    /// `NSWindowStyleMaskTitled | NSWindowStyleMaskResizable` — the exact
    /// mask winit's `is_zoomed` installs as its probe.
    const ZOOM_PROBE: ULong = 0x1 | 0x8;
    const TITLED: ULong = 0x1;

    /// `NSWindow`'s own `setStyleMask:` IMP, captured at install so the shim
    /// can forward every mask it does not swallow.
    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
    /// Set only after the method is actually on the class — a caller that
    /// arrives before winit has registered `WinitWindow` retries next pass
    /// instead of latching "done" on a no-op.
    static DONE: AtomicBool = AtomicBool::new(false);

    extern "C" fn shielded_set_style_mask(this: &mut Object, _cmd: Sel, mask: ULong) {
        let current: ULong = unsafe { msg_send![this, styleMask] };
        if mask == ZOOM_PROBE && current & TITLED == 0 {
            // Borderless window, verbatim probe mask: only `is_zoomed` ever
            // writes this. Swallow it — a borderless window cannot be zoomed,
            // so dropping the probe cannot change the answer it was read for.
            // `winit::WindowDelegate::set_style_mask` still runs its
            // `makeFirstResponder` on the view afterwards — which is where
            // Slint's canvas belongs anyway, so nothing is lost there.
            return;
        }
        let orig: extern "C" fn(&mut Object, Sel, ULong) =
            unsafe { std::mem::transmute(ORIGINAL.load(Ordering::Relaxed)) };
        orig(this, _cmd, mask);
    }

    extern "C" {
        fn method_getTypeEncoding(m: *const objc::runtime::Method) -> *const i8;
        fn method_setImplementation(
            m: *mut objc::runtime::Method,
            imp: objc::runtime::Imp,
        ) -> objc::runtime::Imp;
    }

    /// Add the `setStyleMask:` shim as an override on `WinitWindow` itself —
    /// a class-level `class_addMethod`, not an instance `object_setClass`,
    /// so AppKit's own isa-swizzling (KVO notifications and friends) is left
    /// alone. Idempotent: one class, one method, per process.
    ///
    /// One latent edge is accepted and documented: `set_decorations(true)`
    /// on a window carrying `Resizable` but not `Miniaturizable` computes the
    /// same `0x9` mask this shim swallows. Nothing in this app ever re-enables
    /// decorations — the popover is frameless by design — so the overlap is
    /// unreachable; if that ever changes, the guard needs a caller check, not
    /// a value check.
    pub fn install() {
        if DONE.load(Ordering::SeqCst) {
            return;
        }
        unsafe {
            // The class is registered by winit at window creation, so this
            // only succeeds once a window exists — DONE is therefore set only
            // after the method really landed, and a too-early call retries.
            let Some(cls) = Class::get("WinitWindow") else {
                return;
            };
            let sel = sel!(setStyleMask:);
            let Some(m) = cls.instance_method(sel) else {
                return;
            };
            let orig = m.implementation() as usize;
            if orig == 0 {
                return;
            }
            ORIGINAL.store(orig, Ordering::SeqCst);
            let shim: objc::runtime::Imp = std::mem::transmute(
                shielded_set_style_mask as extern "C" fn(&mut Object, Sel, ULong),
            );
            // The type string is copied off the live method rather than
            // hand-spelled (`v@:Q` vs `v@:L` for NSUInteger) — whatever Apple
            // declared is what the override advertises.
            let types = method_getTypeEncoding(m as *const _ as *mut _);
            if class_addMethod(cls as *const Class as *mut Class, sel, shim, types)
                == objc::runtime::NO
            {
                // `addMethod` refuses when the class already implements the
                // selector itself — e.g. a future winit fixing #4071 on
                // `WinitWindow`. Replacing that IMP keeps the override scoped
                // to winit's class, and `ORIGINAL` captured above is exactly
                // the impl being replaced, so the shim still chains correctly.
                let replaced = method_setImplementation(m as *const _ as *mut _, shim);
                if replaced as usize == 0 {
                    return;
                }
                ORIGINAL.store(replaced as usize, Ordering::SeqCst);
            }
            DONE.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod mask_shield {
    pub fn install() {}
}

fn popover_placed() -> bool {
    POPOVER_PLACED.with(|placed| placed.get())
}

fn position_popover_impl(
    app: &AppWindow,
    anchor: &Anchor,
    pending: &Rc<Cell<Option<PendingPosition>>>,
    shown: Shown,
    force: bool,
) -> bool {
    // Recorded whatever the mode, so that switching into dock mode mid-session
    // does not count the window as never placed. Read without setting: a
    // deferred placement must not consume the flag, or the replay that lands
    // it would see the window as already placed and refuse to move it in
    // dock mode.
    let placed_before = popover_placed();
    if !force && !popover_moves(platform::dock_mode(), placed_before, shown) {
        return false;
    }
    let size = app.window().size();
    if size.width == 0 || size.height == 0 {
        // A click already waiting for its window outranks an ambient cause —
        // a reopen tick landing in the realize gap must not overwrite the
        // `ByTrayClick` whose anchor is the whole reason the replay exists.
        // Only a click still *waiting* on a size counts — a settled one is
        // no longer owed the slot.
        let click_waiting = matches!(
            pending.get(),
            Some(PendingPosition {
                shown: Shown::ByTrayClick,
                settling: false,
                ..
            })
        );
        if !(click_waiting && shown == Shown::ByAnythingElse) {
            pending.set(Some(PendingPosition {
                at: Instant::now(),
                shown,
                settling: false,
            }));
        }
        return false;
    }
    POPOVER_PLACED.with(|placed| placed.set(true));
    let anchor = sanitize_anchor(app, *anchor.borrow());
    // Screen and scale both come from the monitor being placed *onto* —
    // on a cross-screen move `window().scale_factor()` would still answer
    // for the monitor the window is leaving. No monitor to be had: fall
    // back to a screen so large that the *far* edge of `clamp_onto`'s
    // range never bites — not fully unconstrained, since the near edge
    // still pins anything below `POPOVER_MARGIN` (an anchor at or past
    // `x = 0`/`y = 0`, which a real monitor with a negative origin in a
    // multi-monitor layout could legitimately want) up to that margin.
    // Good enough for "winit can name no monitor at all", a state this
    // app cannot otherwise reason about anyway.
    let (screen, scale) =
        target_monitor(app, anchor).unwrap_or(((0.0, 0.0, f64::MAX, f64::MAX), 1.0));
    // Shield the window before any placement near the menu bar: the next
    // content resize would otherwise let winit's `is_zoomed` probe flash a
    // titlebar on the borderless window and `constrainFrameRect` would push
    // it down mid-toggle — the delayed downward jump. See `mask_shield`.
    mask_shield::install();
    let (x, y) = popover_origin(
        anchor,
        (size.width as f64, size.height as f64),
        screen,
        scale,
    );
    app.window()
        .set_position(PhysicalPosition::new(x as i32, y as i32));
    // Keep the request armed as *settling*: the cap sync and the platform's
    // own layout flush their resizes asynchronously, and content that only
    // arrives after the first fetch can keep growing the card — so the size
    // this placement used may not be final. Each later `Resized` replays it
    // forced: the parking courtesy would read it as a new presentation when
    // it is the same one converging. It stays owed while the window is
    // visible — a hidden, dragged, or re-presented window clears it, which
    // is also what protects a dock-mode window the user parked: it only
    // ever got there by a drag, and the drag drops the request.
    pending.set(Some(PendingPosition {
        at: Instant::now(),
        shown,
        settling: true,
    }));
    true
}

/// Whether the window's frame intersects no monitor — the parked-window
/// recovery check. A 0×0 or monitorless answer is not a verdict: the first
/// says the window is not realized yet (a pending placement covers it), the
/// second that there is nothing to check against. Two deliberate
/// simplifications: monitor *full* rects, not work areas — a window parked
/// entirely under the Dock is still judged reachable (the user can see and
/// grab enough of it); and `position()`/`size()` both speak physical
/// pixels, the space the monitor rects already use. Framelessness keeps
/// outer frame and client area equal, which is what makes the two getters
/// commensurate.
fn window_off_screen(app: &AppWindow) -> bool {
    let size = app.window().size();
    if size.width == 0 || size.height == 0 {
        return false;
    }
    let mons = monitors(app);
    if mons.is_empty() {
        return false;
    }
    let pos = app.window().position();
    let frame: ScreenRect = (
        pos.x as f64,
        pos.y as f64,
        size.width as f64,
        size.height as f64,
    );
    !mons.iter().any(|m| rects_overlap(m.0, frame))
}

/// Whether the window already sits where this anchor would put it — the
/// popover hanging off the status item, not a window parked somewhere else
/// (the launch open's fallback spot, or a dock-mode window the user dragged
/// aside). A status-item click reads "the panel, here": only an
/// already-anchored panel toggles closed. Unanswerable cases — no valid
/// anchor, no monitors, no size — call it anchored, so the click keeps its
/// ordinary toggle.
fn window_at_anchor(app: &AppWindow, anchor: &Anchor) -> bool {
    let Some(anchor) = sanitize_anchor(app, *anchor.borrow()) else {
        return true;
    };
    let Some((screen, scale)) = target_monitor(app, Some(anchor)) else {
        return true;
    };
    let size = app.window().size();
    if size.width == 0 || size.height == 0 {
        return true;
    }
    let (tx, ty) = popover_origin(
        Some(anchor),
        (size.width as f64, size.height as f64),
        screen,
        scale,
    );
    let pos = app.window().position();
    // Modest slack: a live status item drifts a few px as the bar reflows and
    // scale rounding adds a couple more — but wide enough to forgive a real
    // displacement would also forgive the ~26px menu-bar push this check
    // exists to notice, so it stays below that.
    const ANCHOR_SLACK: f64 = 20.0;
    (pos.x as f64 - tx).abs() <= ANCHOR_SLACK && (pos.y as f64 - ty).abs() <= ANCHOR_SLACK
}

/// Whether two rects share any area — the off-screen test's unit: a window
/// that meets a monitor at an edge only (`==` on a side) does not overlap it.
fn rects_overlap((ax, ay, aw, ah): ScreenRect, (bx, by, bw, bh): ScreenRect) -> bool {
    ax < bx + bw && ax + aw > bx && ay < by + bh && ay + ah > by
}

/// The directories a provider CLI is looked for in — and, just as importantly,
/// the ones it is handed as `PATH` when it runs.
///
/// A thin wrapper, kept only so `find_bin`/`cli_path_env` and their tests
/// below don't have to move: the list itself is canonical in
/// [`tickover::plugin::cli_install_dirs`] now, shared with
/// `plugin::auth::bin_candidates`'s `oauth-refresh` client discovery, which
/// needed the exact same "where a CLI this app didn't install lives" answer
/// and has no way to reach a function private to this binary.
fn cli_dirs() -> Vec<std::path::PathBuf> {
    tickover::plugin::cli_install_dirs()
}

/// Locate a CLI binary by name (a bundled app has a minimal PATH). Prefers the
/// real npm/homebrew install over anything in PATH.
///
/// On Windows a bare name is resolved through `PATHEXT`, which the plugin
/// manifests writing `bin = "codex"` have no reason to know about — an
/// npm-global install ships `codex.cmd`/`codex.exe` side by side, and some
/// tools ship a `.bat` wrapper instead. Trying `""`, `.exe`, `.cmd`, `.bat` in
/// that order (extensionless first, so a real binary still wins when one
/// exists) is the same list `plugin::auth::bin_candidates` tries for
/// `oauth-refresh` client discovery, so the two resolvers agree on what "this
/// name is installed" means.
fn find_bin(name: &str) -> Option<std::path::PathBuf> {
    let mut dirs_to_check = cli_dirs();
    if let Some(p) = std::env::var_os("PATH") {
        // An empty `PATH` entry (a leading, trailing or doubled `:`) means
        // "the current directory" — POSIX's own convention, and never a
        // place this app should go looking for a plugin's binary: "current
        // directory" for a menu-bar app is wherever it happened to be
        // launched from. `is_absolute()` refuses that and any other relative
        // entry, matching `plugin::auth::bin_candidates`'s own filter — the
        // two resolvers agree on what "on PATH" means, not only on the
        // install directories they add ahead of it.
        dirs_to_check.extend(std::env::split_paths(&p).filter(|d| d.is_absolute()));
    }
    find_bin_in(&dirs_to_check, name)
}

/// The directory-search half of [`find_bin`], split out so a test can hand it
/// a temp directory instead of mutating the real `PATH`.
fn find_bin_in(dirs: &[std::path::PathBuf], name: &str) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "windows")]
    {
        dirs.iter()
            .flat_map(|d| {
                ["", ".exe", ".cmd", ".bat"]
                    .iter()
                    .map(move |suffix| d.join(format!("{name}{suffix}")))
            })
            .find(|c| c.is_file())
    }
    #[cfg(not(target_os = "windows"))]
    {
        dirs.iter()
            .map(|d| d.join(name))
            .find(|c| tickover::plugin::is_executable_file(c))
    }
}

/// `PATH` for a spawned CLI: whatever this process inherited, **then**
/// [`cli_dirs`], so a wrapper script can reach its interpreter (see
/// [`cli_dirs`]).
///
/// Appended, not prepended — the opposite of [`find_bin`], and deliberately.
/// `find_bin` is choosing *which* CLI to run and prefers a real install over
/// whatever a stray PATH entry offers. This is the environment that CLI then
/// runs in, unattended, and every one of these directories is user-writable:
/// putting them first would let anything dropped in one shadow the `git`,
/// `ssh` or `curl` the CLI reaches for. Appending only ever *adds* places to
/// look, which is all the interpreter needed.
///
/// Joining can only fail on a directory containing the path separator itself,
/// which none of these do; if it somehow does, the caller keeps the inherited
/// environment rather than invents a truncated one.
fn cli_path_env() -> Option<std::ffi::OsString> {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<std::path::PathBuf> = std::env::split_paths(&inherited).collect();
    dirs.extend(cli_dirs());
    std::env::join_paths(dirs).ok()
}

/// A directory name unique to this one ping run: no two calls, even from the
/// same process in the same nanosecond, resolve to the same path. Mirrors
/// `config::test_scratch_path`'s own reasoning (pid, then nanoseconds, then a
/// counter, each closing the gap the one before it leaves open) — this is the
/// same problem `ping_cwd` has, one directory per run rather than one config
/// file per test thread.
fn unique_ping_workdir_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "tickover-ping-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        SEQ.fetch_add(1, Ordering::Relaxed),
    )
}

/// Create `dir` fresh — `0o700` on unix, atomically at creation rather than
/// restricted afterwards, so there is no window in which it sits at the OS
/// default and readable by anything else this user runs. Nothing is ever
/// written into it today; the mode is what keeps that true if some future
/// CLI ever does, rather than relying on it staying accidentally so.
///
/// The parent is created recursively — not because [`ping_cwd`]'s primary
/// candidate needs it (its parent is `temp_dir()`, which always exists),
/// but because its fallback does: `…/ping-workdir`, a sibling of the
/// plugins directory, has no reason to exist yet on an install where the
/// primary candidate has never once failed. `dir` itself, the leaf, is not
/// created recursively: `DirBuilder::create` without `.recursive(true)` is
/// `mkdir`'s own `O_EXCL` semantics, refusing outright if `dir` already
/// exists rather than quietly succeeding on it without touching its mode or
/// its contents. A name this function is handed twice breaks the contract
/// `unique_ping_workdir_name`'s own doc names (a name that should never
/// repeat) — this is what makes that loud, an `Err` right here, instead of a
/// working directory silently shared between two runs.
fn create_ping_workdir(dir: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = dir.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(dir)
    }
}

/// The directory the ping's command runs in: a fresh, empty one this app owns
/// and nobody else has had a chance to put anything into, created new for
/// this one run and removed by [`spawn_hello`] once it ends.
///
/// Not the home directory, or any descendant of it. These CLIs read the
/// directory they start in — `codex exec` picks up `AGENTS.md` from it as
/// instructions — and the ping is a model run on a timer that nobody is
/// watching and whose output is discarded. Handing it the home directory's
/// contents (or a stray `AGENTS.md` some other program already left in a
/// *reused* working directory) as instructions is the ideal setup for a
/// prompt injection; a directory created fresh moments ago, under the OS temp
/// dir, gives it nothing to read that this run didn't put there itself —
/// which today is nothing at all.
///
/// Falls back to a fresh directory beside the plugins folder if the OS temp
/// directory itself can't be created into (unlikely — temp_dir() is the one
/// location almost every process can always write to — but a wedged
/// filesystem is not impossible), and to `None` — skip the ping, do not run
/// it anywhere — if even that fails. The old, single, *reused* `ping-workdir`
/// this app used to run every ping from is gone: reusing one directory across
/// runs is exactly the "an AGENTS.md left there is read" gap a fresh one per
/// run closes.
fn ping_cwd() -> Option<std::path::PathBuf> {
    ping_cwd_from(
        &std::env::temp_dir(),
        &seed::plugins_dir().with_file_name("ping-workdir"),
    )
}

/// The pure-parents half of [`ping_cwd`] — which two directories it tries
/// under is a parameter rather than `std::env::temp_dir()`/`seed::plugins_dir()`
/// read here directly, so a test can name a parent of its own and never risk
/// the fallback branch reaching the real `seed::plugins_dir()` (under the
/// real `$HOME`) the way calling [`ping_cwd`] itself would if its *first*
/// attempt ever happened to fail on the machine running the test.
fn ping_cwd_from(
    primary_parent: &std::path::Path,
    fallback_parent: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let name = unique_ping_workdir_name();
    let primary = primary_parent.join(&name);
    if create_ping_workdir(&primary).is_ok() {
        return Some(primary);
    }
    let fallback = fallback_parent.join(&name);
    match create_ping_workdir(&fallback) {
        Ok(()) => {
            diag::line(format!(
                "auto-ping: {} unavailable, using {} instead",
                primary.display(),
                fallback.display()
            ));
            Some(fallback)
        }
        Err(e) => {
            diag::line(format!(
                "auto-ping: skipped — no working directory could be created ({e})"
            ));
            None
        }
    }
}

/// How long the ping's command may run before it is killed.
///
/// It exists to bound a *hang* — a CLI waiting on a read that never returns
/// holds a thread and a process for as long as this app lives. Deliberately
/// far longer than any healthy answer takes (the real thing is seconds),
/// because the failure it guards against is unbounded while killing a slow but
/// living run would be a worse bug than the one being fixed.
const PING_DEADLINE: Duration = Duration::from_secs(600);

/// Most stderr worth quoting from a failed run; the rest is dropped. A CLI
/// that fails by printing a megabyte must not put a megabyte in the log.
///
/// Two units under one name: [`drain_capped`] applies it as a **byte** cap on
/// the raw read, which is where it actually does the work; [`quotable`]'s own
/// `.take(PING_STDERR_MAX)` then applies the same number again as a
/// **character** cap. That second application cannot currently cut
/// anything — a lossy UTF-8 decode of at most this many bytes never yields
/// more than this many characters — so it stands as a defensive floor under
/// a name that promises one unit, not two, should a caller ever hand
/// `quotable` more bytes than `drain_capped` already bounded.
const PING_STDERR_MAX: usize = 2000;

/// A command's stderr as one quotable line.
///
/// Cut by **characters**, not bytes: replacing an invalid byte with `U+FFFD`
/// makes the lossy decode longer than the bytes it read, so a byte-indexed
/// `String::truncate` could land inside a character — which panics, in a
/// thread whose whole job is reporting that something else went wrong.
///
/// Newlines become `⏎` so one failure stays one line: the log is grepped, and
/// its trimming counts on a record being a line.
fn quotable(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .trim()
        .chars()
        .take(PING_STDERR_MAX)
        .map(|c| if c == '\n' || c == '\r' { '⏎' } else { c })
        .collect()
}

/// How a command that was started ended.
#[derive(Debug)]
enum RunOutcome {
    /// It exited on its own.
    Exited(std::process::ExitStatus),
    /// It outlived the deadline and was killed.
    Killed,
    /// Waiting on it failed; it has been killed and reaped anyway.
    Unwaitable(std::io::Error),
}

/// What a renewal-eligible ping's run resolved to, for
/// [`report_renewal_outcome`] — every [`RunOutcome`] a spawned command can
/// reach, plus [`Self::SpawnFailed`] for the one failure that happens
/// *before* a [`RunOutcome`] can even exist: `Command::spawn` itself
/// erroring inside [`spawn_hello`]'s background thread, which never produces
/// a child to wait on at all. Only [`Self::Exited`] can be a success — a
/// non-zero status, same as [`Self::Killed`]/[`Self::Unwaitable`]/
/// [`Self::SpawnFailed`], counts as a spent attempt — past
/// [`RENEWAL_FAST_ATTEMPTS`] of them, [`renewal_ping_due`] retries hourly
/// instead of every ten minutes, never fewer.
#[derive(Debug, Clone, Copy)]
enum RenewalPingOutcome {
    /// `Command::spawn` failed inside [`spawn_hello`]'s background thread —
    /// a binary that exists but could not actually be executed (permission
    /// denied, wrong architecture).
    SpawnFailed,
    /// The process ran and exited, successfully or not.
    Exited(std::process::ExitStatus),
    /// It outlived [`PING_DEADLINE`] and was killed.
    Killed,
    /// Waiting on it failed; its own fate could not be determined, so it is
    /// treated the same as [`Self::Killed`] — not a success.
    Unwaitable,
}

impl From<&RunOutcome> for RenewalPingOutcome {
    fn from(outcome: &RunOutcome) -> Self {
        match outcome {
            RunOutcome::Exited(status) => RenewalPingOutcome::Exited(*status),
            RunOutcome::Killed => RenewalPingOutcome::Killed,
            RunOutcome::Unwaitable(_) => RenewalPingOutcome::Unwaitable,
        }
    }
}

/// Kill `child` and, on unix, everything else sharing its process group —
/// which is only ever the group [`spawn_hello`] put it in alone via
/// `process_group(0)` at spawn time, pgid equal to its own pid. A plain
/// `child.kill()` only ever reaches that one direct process; an agent CLI
/// that shells out to a sub-process to do the actual model call leaves that
/// sub-process running (and, on the log-file engines, still writing to the
/// very file this app is polling) long after this function returns. Signaling
/// the negative of the pid is what `kill(2)` defines as "the whole group"
/// rather than "the one process" — safe here specifically because
/// `process_group(0)` guarantees this pid *is* that group's id, not merely
/// happens to be for now.
///
/// Windows has no such signal in `std`, nor a job object this app creates for
/// the ping — `child.kill()` there always was, and still is, direct-child
/// only. A hung grandchild on Windows outlives the deadline; there is nothing
/// in the standard library this function can reach for to change that
/// without taking on a job-object dependency for one CLI ping.
fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        // SAFETY: `kill` with a valid pid and a fixed, always-defined signal
        // number has no memory-safety contract to uphold — the "unsafe" here
        // is FFI, not aliasing or lifetimes. Its error case (already exited,
        // or the pid was reused since) is exactly what `child.wait()` right
        // after this call already handles either way.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

/// Remove the ping's working directory: once its run is over, or once it is
/// clear no run will happen in it at all (`Command::spawn` or the thread
/// meant to call it never started). A failure to remove it is logged rather
/// than swallowed, so it is visible instead of read, by omission, as "the
/// directory always goes away with the run".
///
/// Attempted the same way on every platform, but the two differ in how
/// often that log line can actually fire. On unix, removing a directory
/// that is still some process's current directory is allowed regardless —
/// and on the one call site where a command did run, `kill_process_tree`
/// reaches the whole process group it was started in (`process_group(0)`
/// at spawn time — see that function's own doc), so there is no grandchild
/// left holding `dir` open by the time this runs. Windows has neither: the
/// OS refuses to remove a directory anything still has open as its cwd, and
/// `kill_process_tree` there only ever reaches the one direct child — so a
/// grandchild that outlived the deadline's kill can leave this failing for
/// real.
fn cleanup_ping_workdir(dir: &std::path::Path) {
    if let Err(e) = std::fs::remove_dir_all(dir) {
        diag::line(format!(
            "auto-ping: could not remove {} after the run: {e}",
            dir.display()
        ));
    }
}

/// Read `source` to EOF, appending into `sink` and keeping only the last
/// `cap` bytes of it — the loop [`run_with_deadline`]'s own drain thread
/// runs, pulled out so a test can drive it against anything that implements
/// `Read`, not only a real pipe.
///
/// A signal landing mid-read is not a failure to read the pipe — retried
/// rather than treated as EOF, the same convention `auth.rs`'s file-scan
/// loop uses for the same syscall. Any other `Err` *is* treated as EOF: read
/// to EOF even when most of what comes back is dropped, because stopping
/// early would close this end, and the next thing the command wrote would
/// kill it, turning "warned more than we cared to quote" into a failed ping
/// — see [`run_with_deadline`]'s own doc for the rest of that reasoning.
fn drain_capped(mut source: impl std::io::Read, sink: &std::sync::Mutex<Vec<u8>>, cap: usize) {
    let mut chunk = [0u8; 4096];
    loop {
        match source.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut kept) = sink.lock() {
                    kept.extend_from_slice(&chunk[..n]);
                    let over = kept.len().saturating_sub(cap);
                    kept.drain(..over);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Wait for `child`, killing it (and, on unix, its whole process group — see
/// [`kill_process_tree`]) if it outlives `deadline`. Returns how it ended,
/// plus up to [`PING_STDERR_MAX`] bytes of the **tail** of its stderr.
///
/// Split out from [`spawn_hello`] so the three things that are easy to get
/// wrong here — the deadline, the drain, and which end of the output is kept
/// — can be tested against a real process without a plugin, a manifest, or a
/// provider (see this module's tests).
///
/// The tail rather than the head: a CLI that fails usually says why last, and
/// what precedes it is warnings. `diag.rs` keeps the tail of the log for the
/// same reason.
fn run_with_deadline(mut child: std::process::Child, deadline: Duration) -> (RunOutcome, Vec<u8>) {
    // Drained on a thread of its own rather than after the wait: a command
    // chatty enough to fill the pipe would otherwise block writing to it while
    // we block waiting for it to exit, and neither would move again. Read to
    // EOF even though most of it is dropped — stopping early would close this
    // end, and the next thing the command wrote would kill it, turning "warned
    // more than we cared to quote" into a failed ping.
    //
    // Shared rather than joined: the pipe stays open while *anything* holds
    // its write end, and a killed command may well have left a grandchild that
    // inherited it. Joining could then wait forever — reinstating, inside the
    // deadline's own cleanup, the hang the deadline exists to stop.
    let stderr = child.stderr.take();
    let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let sink = std::sync::Arc::clone(&collected);
    // `Builder::spawn`, not `thread::spawn`: the latter panics if the OS won't
    // hand out a thread. This is not the harmless case the comment here used
    // to claim: the closure — and the `ChildStderr` it moved — is dropped
    // right along with the failed `spawn` call, which closes this process's
    // read end of the pipe; `Command` leaves the child's `SIGPIPE`
    // disposition at `SIG_DFL`, so the very next line the child writes to
    // stderr kills it outright. That is not "the same as if it had produced
    // no output" — it is a signal death nothing here reported. Killed
    // explicitly below instead, so the run's actual fate is the one that
    // gets logged.
    if let Err(e) = std::thread::Builder::new().spawn(move || {
        if let Some(stderr) = stderr {
            drain_capped(stderr, &sink, PING_STDERR_MAX);
        }
    }) {
        diag::line(format!(
            "auto-ping: could not start the stderr drain thread: {e} — killing the run"
        ));
        kill_process_tree(&mut child);
    }

    let expiry = Instant::now() + deadline;
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break RunOutcome::Exited(status),
            Ok(None) if Instant::now() >= expiry => {
                // Asked once more first: a process that finished during the
                // last sleep is not one this deadline killed, and reporting it
                // as killed would send someone looking for a hang that never
                // happened — including one that finished with a non-zero exit
                // code, which is a real failure to report as itself, not as a
                // hang this deadline invented. Code-reviewed rather than
                // test-covered: the race this closes is between this
                // `try_wait` and the loop's own one a moment earlier, a gap of
                // function-call overhead — nothing a real subprocess's timing
                // can be made to land inside on purpose.
                if let Ok(Some(status)) = child.try_wait() {
                    break RunOutcome::Exited(status);
                }
                kill_process_tree(&mut child);
                break match child.wait() {
                    Ok(status) if status.success() => RunOutcome::Exited(status),
                    _ => RunOutcome::Killed,
                };
            }
            // Polled rather than blocked on, because a blocking wait can't be
            // woken by a deadline. A quarter-second costs nothing against a
            // command that normally takes seconds.
            Ok(None) => std::thread::sleep(Duration::from_millis(250)),
            Err(e) => {
                // Whatever went wrong asking after it, this process started
                // it: end it (and, on unix, whatever it started) and reap it
                // rather than leave it behind.
                kill_process_tree(&mut child);
                let _ = child.wait();
                break RunOutcome::Unwaitable(e);
            }
        }
    };
    // Whatever the drain has by now. It is still running if a grandchild holds
    // the pipe; that thread ends when the last writer does.
    let raw = collected
        .lock()
        .map(|kept| kept.clone())
        .unwrap_or_default();
    (outcome, raw)
}

/// Fire-and-forget CLI run, stdout discarded, everything else recorded. A
/// failure to start, a non-zero exit, or a run that outlives
/// [`PING_DEADLINE`], is recorded **with the command's own stderr quoted**:
/// the whole point of the ping is a run nobody watches, and the one line that
/// explains such a failure ("Not inside a trusted directory…") is the one that
/// used to be thrown away with it.
///
/// Returns whether a run was actually attempted — `true` once the
/// background thread starts, `false` for the two ways this can fail before
/// that (no working directory, the thread itself failing to start). Not
/// whether the command inside it successfully *starts*: `Command::spawn`
/// itself runs on that background thread, so its own outcome is not known
/// synchronously either — the same uncertainty the window-ping call site
/// already tolerates (`config::set_plugin_pinged_at` is recorded before a
/// run that might not start either). For the renewal call
/// site, which credits [`LAST_RENEWED_FOR`] *before* calling this (see
/// [`credit_renewal`]'s own doc for why), this return is what tells it
/// whether that credit needs undoing itself: `false` means nothing else will
/// ever run to notice it on this attempt's behalf, so the caller must
/// [`uncredit_renewal`] right away. For every way the run itself can end
/// once it does start — `Command::spawn` failing inside the thread, a plain
/// exit, a deadline kill, a wait that failed — `on_renewal_outcome`, when
/// given, is reported through [`report_renewal_outcome`] from inside the
/// thread at the point each becomes known, so a run that started but did not
/// succeed still counts as a spent attempt — what steers [`renewal_ping_due`]
/// from every ten minutes to every hour once [`RENEWAL_FAST_ATTEMPTS`] of
/// them have failed, rather than either cadence stopping outright. Carries
/// the exact [`RenewalRecord`] [`credit_renewal`]
/// returned for this attempt, not just its `renewal` value —
/// `report_renewal_outcome` guards on the whole record, so this is what it
/// has to be handed back with, `attempts` and all. `None` for the window
/// ping, which has no renewal record to update.
fn spawn_hello(
    bin: std::path::PathBuf,
    args: Vec<String>,
    on_renewal_outcome: Option<(String, RenewalRecord)>,
) -> bool {
    let Some(cwd) = ping_cwd() else {
        diag::line(format!(
            "auto-ping: {} not run — no working directory available",
            bin.display()
        ));
        return false;
    };
    let path = cli_path_env();
    // `Builder::spawn`, not `thread::spawn`: the latter panics if the OS won't
    // hand out a thread. Nothing needs unwinding if it does fail — the ping is
    // already recorded as sent on the same tick that decided to send it (see
    // that call site's own comment), same as if the command inside had failed
    // to start.
    let bin_for_log = bin.clone();
    // Cloned rather than moved: `cwd` already exists on disk by this point
    // (`ping_cwd` created it), and if the thread below never runs at all —
    // the one failure a moved value can't clean up after itself from — this
    // is what removes it instead of leaking one directory per failed spawn.
    let cwd_for_cleanup = cwd.clone();
    match std::thread::Builder::new().spawn(move || {
        let mut cmd = std::process::Command::new(&bin);
        cmd.args(&args)
            .current_dir(&cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        if let Some(path) = path {
            cmd.env("PATH", path);
        }
        // Its own process group, pgid == its own pid — what lets
        // `run_with_deadline`'s force-kill reach a grandchild (an agent CLI
        // that shells out to do the actual model call) instead of only ever
        // the direct child. `0` here means "use the child's own future pid",
        // not "join this app's own group" — nothing else already runs there.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        diag::line(format!(
            "auto-ping: running {} {}",
            bin.display(),
            args.join(" ")
        ));
        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                diag::line(format!("auto-ping: {} did not start: {e}", bin.display()));
                // Nothing else ever reads or writes `cwd` when the command
                // itself never started, so there is no grandchild here to
                // make the removal fail the way `cleanup_ping_workdir`'s own
                // doc describes — but a removal that fails is logged, not
                // assumed, the same way it is at every other exit from this
                // closure.
                cleanup_ping_workdir(&cwd);
                if let Some((surface_key, credited)) = &on_renewal_outcome {
                    report_renewal_outcome(surface_key, *credited, RenewalPingOutcome::SpawnFailed);
                }
                return;
            }
        };

        let (outcome, raw) = run_with_deadline(child, PING_DEADLINE);
        if let Some((surface_key, credited)) = &on_renewal_outcome {
            report_renewal_outcome(surface_key, *credited, RenewalPingOutcome::from(&outcome));
        }
        let quoted = match quotable(&raw) {
            why if why.is_empty() => String::new(),
            why => format!(": {why}"),
        };
        match outcome {
            RunOutcome::Exited(status) if status.success() => {
                diag::line(format!("auto-ping: {} finished", bin.display()));
            }
            RunOutcome::Exited(status) => {
                diag::line(format!(
                    "auto-ping: {} exited with {status}{quoted}",
                    bin.display()
                ));
            }
            RunOutcome::Killed => diag::line(format!(
                "auto-ping: {} killed after {}s without finishing{quoted}",
                bin.display(),
                PING_DEADLINE.as_secs()
            )),
            RunOutcome::Unwaitable(e) => {
                diag::line(format!(
                    "auto-ping: {} could not be waited on: {e}",
                    bin.display()
                ));
            }
        }
        cleanup_ping_workdir(&cwd);
    }) {
        Ok(_handle) => true,
        Err(e) => {
            diag::line(format!(
                "auto-ping: {} could not start the thread to run it: {e}",
                bin_for_log.display()
            ));
            // Nothing else ever reads or writes `cwd_for_cleanup` when the
            // thread that was going to run the command never started —
            // logged rather than assumed if it fails regardless, same as
            // every other removal in this function.
            cleanup_ping_workdir(&cwd_for_cleanup);
            false
        }
    }
}

/// The mapping [`ping_host_reachable`] makes from a resolve attempt to its
/// own boolean answer, factored out so a test can drive that mapping with a
/// canned `resolve` instead of a real DNS lookup. Production supplies the
/// real `ToSocketAddrs` check as the closure, called with `host`; a test
/// supplies one that returns `true`/`false` outright. What this proves is
/// the *forwarding* — that whatever `resolve` decides for `host` is what
/// [`ping_host_reachable`] reports, unchanged — not that any particular
/// hostname actually fails to resolve, which nothing in this suite
/// exercises against a real resolver (a resolver that synthesises an
/// answer for anything, wildcard DNS or a captive portal, would make that
/// a flaky thing to assert on anyway).
fn ping_host_reachable_with<F: FnOnce(&str) -> bool>(host: &str, resolve: F) -> bool {
    resolve(host)
}

/// Whether `host` resolves at all — the cheapest available proxy for "the
/// network is up" before a ping (and, for a renewal, one of its attempts) is
/// spent on a machine that just woke from sleep or whose DNS resolver is
/// still down. A ping launched against a host that does not even resolve
/// cannot succeed, and the CLI's own first request would fail exactly the
/// same way a moment later — this just finds that out before a process, a
/// temp directory, and (for a renewal) an attempt are spent learning it the
/// slow way.
///
/// Blocking, with no timeout of its own. This runs on [`ping_network_gate`]'s
/// own probe thread — never the tick thread, which would otherwise stall for
/// as long as the resolver takes — and at most one such thread exists per
/// plugin at any time ([`PingProbe::in_flight`]), so a resolver that never
/// returns leaves exactly one thread blocked here, forever, rather than a
/// fresh one racing it every [`PING_PROBE_TTL`]. [`ping_probe_decision`]'s
/// own [`PING_PROBE_DEADLINE`] is what bounds how long a *caller* waits on
/// that thread's eventual answer; it is not enforced here.
fn ping_host_reachable(host: &str) -> bool {
    ping_host_reachable_with(host, |host| {
        (host, 443)
            .to_socket_addrs()
            .is_ok_and(|mut addrs| addrs.next().is_some())
    })
}

/// The `[http]` host a plugin's ping should be seen resolving before it
/// runs — the first (and only) `[[http.request]]`'s URL, substituted with
/// the plugin's *current* `[[option]]` values ([`plugin_options`],
/// [`substitute_options`]) exactly as `engine_http::resolve_request_url`
/// substitutes it before the request is ever dialled, then read through the
/// same [`https_host`] every credential-disclosure check in this app already
/// trusts to read a URL's authority the way the request actually will.
///
/// Substituting first is not optional: a manifest whose host reads
/// `https://{option.beta}.example.com/x` still validates (`{`/`}` are not
/// forbidden host code points — the identical shape `registry.rs`'s own
/// trust-dialog disclosure substitutes for, in `push_dest_host_for_disclosure`),
/// and reading `https_host` off the raw template would probe the literal
/// placeholder text — a host nothing can ever resolve — rather than whatever
/// host the option's current value actually names, which would read this
/// plugin's ping as unreachable forever.
///
/// A plugin with no `[http]` section at all (the log-file engine reads
/// local files, not a network endpoint) has no host to check, so [`None`]
/// here is what tells [`ping_network_gate`] to treat it as always reachable.
fn ping_host(m: &PluginManifest) -> Option<String> {
    m.http
        .as_ref()
        .and_then(|h| h.request.first())
        .and_then(|r| https_host(&substitute_options(&r.url, &plugin_options(m))))
}

/// Plugin ids the background probe thread ([`ping_network_gate`]'s own
/// `(plugin_id, host)` pairs logged as unreachable, so an outage is logged
/// once, not every time it is asked about — keyed on both, not `plugin_id`
/// alone, because [`ping_host`] can name a different host for the same
/// plugin from one tick to the next (an `{option.<key>}` host whose option
/// flips), and a changed host is a new outage worth its own line, not
/// silence because the *old* one was already logged. [`ping_network_gate`]
/// itself is entered every one-second tick for as long as a ping stays
/// due — neither call site advances `pinged_at` on a skip, so nothing here
/// waits for the shared floor or the renewal backoff to come back around
/// before asking again — but [`PING_PROBE`]'s cache, and the in-flight
/// check ahead of it, answer almost every one of those asks without a
/// fresh probe, and this set is what keeps even a probe that resolves
/// quickly every 30 seconds from repeating the same log line once for
/// every one it runs. Written from two places: [`note_unreachable`], which
/// both the probe thread (once it actually finishes with a negative
/// answer) and [`ping_network_gate`] itself (the moment an in-flight probe
/// crosses [`PING_PROBE_DEADLINE`] without ever finishing) call through —
/// sharing one set between them is what keeps a probe that eventually does
/// finish from logging the same outage a second time. Cleared silently by
/// the probe thread the moment a later probe for the same pair finds the
/// host reachable again — the interesting event is the outage starting and
/// ending, not this app noticing the network came back.
/// [`PingNetwork::Pending`] from a probe still comfortably inside the
/// deadline is not itself a finding about the network and is never logged.
static PING_NET_DOWN: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);

/// How long one [`PING_PROBE`] answer is trusted before [`ping_network_gate`]
/// spawns a fresh probe for it — long enough that a plugin with a ping due
/// every tick is not re-resolving its host every second, short enough that a
/// genuine recovery is still noticed well inside the ten-minute floor either
/// kind of ping already imposes.
const PING_PROBE_TTL: Duration = Duration::from_secs(30);

/// How long a probe may stay `in_flight` before [`ping_probe_decision`]
/// stops waiting on it and answers [`PingNetwork::Unreachable`] instead of
/// [`PingNetwork::Pending`], without spawning a second thread to race the
/// one already running: a resolver that never returns then costs exactly
/// one thread, however long the outage lasts, rather than one every
/// [`PING_PROBE_TTL`].
const PING_PROBE_DEADLINE: Duration = Duration::from_secs(5);

/// What [`ping_network_gate`] answers for one plugin on a given call — see
/// that function's own doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PingNetwork {
    /// The host resolved, within [`PING_PROBE_TTL`]: the ping may run.
    Reachable,
    /// The host did not resolve, within [`PING_PROBE_TTL`] — or a probe has
    /// been running longer than [`PING_PROBE_DEADLINE`] without answering:
    /// the ping must not run this tick.
    Unreachable,
    /// No trustworthy answer yet — the first ask for this plugin and host,
    /// or a probe still `in_flight` for less than [`PING_PROBE_DEADLINE`].
    /// Read exactly like [`Self::Unreachable`] at both call sites: the ping
    /// must not run this tick, but this is never logged as an outage on its
    /// own — only an actual failed resolve is.
    Pending,
}

/// One plugin's [`ping_network_gate`] polling state — see [`PING_PROBE`].
#[derive(Debug, Clone, Default)]
struct PingProbe {
    /// The host this state describes — compared against the host being
    /// asked about on every call, so a cached answer or an in-flight probe
    /// for a host this plugin no longer names (an `{option.<key>}` value
    /// changed) is treated as if nothing were known at all, rather than
    /// being trusted or ridden by mistake. The default, an empty string,
    /// never matches a real host, which is exactly right for a plugin
    /// never asked about before.
    host: String,
    /// A background thread is currently resolving `host`; cleared by that
    /// thread once it has an answer, whatever the answer is.
    in_flight: bool,
    /// When the current probe (`in_flight == true`) was spawned — read
    /// against [`PING_PROBE_DEADLINE`] to tell a probe merely still running
    /// from one that has run long enough to answer
    /// [`PingNetwork::Unreachable`] without waiting on it any further.
    /// Meaningless while `in_flight` is `false`.
    started: Option<Instant>,
    /// The most recent answer for `host` and when it was recorded, if any —
    /// read against [`PING_PROBE_TTL`] to tell a still-trusted answer from a
    /// stale one a fresh probe is owed for.
    last: Option<(Instant, bool)>,
}

/// Per-plugin [`PingProbe`] state — see [`ping_network_gate`]'s own doc for
/// why this exists as a cache with a background refresh rather than asking
/// [`ping_host_reachable`] directly: the tick thread that would otherwise
/// block on it also drives the Slint event loop, and a resolver hung by the
/// exact dark-wake / no-network state this whole mechanism exists to detect
/// can stall far longer than any one tick should ever take.
static PING_PROBE: Mutex<Option<HashMap<String, PingProbe>>> = Mutex::new(None);

/// The pure half of [`ping_network_gate`]: given one plugin's [`PingProbe`],
/// the host it is currently being asked about, and the current instant,
/// what to answer and whether the caller should go on to spawn a fresh
/// probe. Split out — the same way [`renewal_ping_due`] is split from
/// [`credit_renewal`] — so the state machine itself (which of three answers
/// a given state produces, and when a new probe is owed) can be tested
/// without a real thread or a real DNS lookup.
///
/// `state.host != host` reads exactly like a plugin never asked about
/// before — whatever `last` or `in_flight` says belongs to a host nobody is
/// asking about any more, so it is never trusted and never ridden, only
/// ever overwritten by a fresh probe the caller spawns for the *new* host.
///
/// Otherwise: a `last` answer younger than [`PING_PROBE_TTL`] is trusted
/// outright, whatever `in_flight` says (it can only be left over from a
/// probe already superseded by this one). Past that, or with no `last` at
/// all: a probe already `in_flight` for less than [`PING_PROBE_DEADLINE`]
/// is ridden rather than duplicated ([`PingNetwork::Pending`], no spawn);
/// one running longer than that answers [`PingNetwork::Unreachable`]
/// instead — still without spawning a second thread to race the one still
/// out there, which is what keeps a genuinely hung resolver to exactly one
/// thread no matter how long the outage lasts. No probe in flight at all is
/// the only case that asks its caller to spawn one, meanwhile answering
/// [`PingNetwork::Pending`].
fn ping_probe_decision(state: &PingProbe, host: &str, now: Instant) -> (PingNetwork, bool) {
    if state.host == host {
        if let Some((at, reachable)) = state.last {
            if now.saturating_duration_since(at) < PING_PROBE_TTL {
                let answer = if reachable {
                    PingNetwork::Reachable
                } else {
                    PingNetwork::Unreachable
                };
                return (answer, false);
            }
        }
        if state.in_flight {
            let age = state.started.map_or(Duration::ZERO, |started| {
                now.saturating_duration_since(started)
            });
            let answer = if age < PING_PROBE_DEADLINE {
                PingNetwork::Pending
            } else {
                PingNetwork::Unreachable
            };
            return (answer, false);
        }
    }
    (PingNetwork::Pending, true)
}

/// The mutation [`ping_network_gate`] performs once [`ping_probe_decision`]
/// has asked for a probe: stamp `host` as the in-flight probe's target.
/// On a host change the whole state is dropped first — everything cached in
/// it was learned for the host nobody is asking about any more, and while
/// `ping_probe_decision` refuses to *answer* from a mismatched `last`, the
/// refusal only holds while `state.host` still names the old host: left in
/// place under the new stamp, that `last` would read next tick as a fresh
/// verdict about the new one, crediting it with the old host's reachability.
/// (The probe thread's own write-back is guarded by `state.host ==
/// probe_host`, so it can never be the thing that clears this.) A respawn
/// for the *same* host keeps `last` — stale past [`PING_PROBE_TTL`], it is
/// already ignored, and dropping it would only widen the window in which
/// nothing is known.
fn ping_probe_stamp(state: &mut PingProbe, host: &str) {
    if state.host != host {
        *state = PingProbe::default();
    }
    state.host = host.to_string();
    state.in_flight = true;
    state.started = Some(Instant::now());
}

/// Insert `key` into `set`, returning whether it was not already
/// there — the shared shape behind every "log this once, not on every
/// check" dedupe in this file ([`PING_NET_DOWN`] via [`note_unreachable`],
/// [`PING_BIN_MISSING`] via [`ping_binary`]): a caller logs exactly when
/// this returns `true`. Pulled out as its own pure function, rather than a
/// bare `set.insert(key)` repeated at each call site, so the dedupe
/// state machine itself — insert once, log; insert again unchanged, don't;
/// clear; insert once more, log again — can be tested without a global
/// `Mutex` or a real [`diag::line`] call standing in the way. Clearing needs
/// no helper of its own: a plain `set.remove(&key)` already reads as
/// intended at each of its own call sites.
fn note_missing<K: Eq + std::hash::Hash>(set: &mut HashSet<K>, key: K) -> bool {
    set.insert(key)
}

/// Logs `(plugin_id, host)` as unreachable in [`PING_NET_DOWN`], once per
/// outage — called both by the probe thread once it actually finishes with
/// a negative answer, and by [`ping_network_gate`] itself the moment an
/// in-flight probe crosses [`PING_PROBE_DEADLINE`] without having finished
/// at all (see [`ping_probe_decision`]'s own doc for that branch), so a
/// resolver that never returns is not silent forever. Sharing one set
/// between the two, through [`note_missing`], is what keeps a probe that
/// eventually does finish from logging the same outage a second time.
fn note_unreachable(plugin_id: &str, host: &str) {
    let mut down = PING_NET_DOWN.lock().unwrap_or_else(|e| e.into_inner());
    let down = down.get_or_insert_with(HashSet::new);
    if note_missing(down, (plugin_id.to_string(), host.to_string())) {
        diag::line(format!(
            "auto-ping: {plugin_id} — {host} does not resolve, not pinging until it does"
        ));
    }
}

/// Whether a ping for `plugin_id` may run this tick, given `host` — the
/// plugin's own `[http]` host from [`ping_host`], or `None` for a plugin
/// that names no network endpoint at all, which is always [`PingNetwork::
/// Reachable`].
///
/// Never blocks. The tick thread that calls this also drives the Slint
/// event loop, so a DNS lookup — which can hang for as long as a machine's
/// resolver is stuck, exactly the dark-wake state this exists to detect —
/// must never run on it directly. Instead, [`ping_probe_decision`] answers
/// from [`PING_PROBE`]'s cached answer for `plugin_id` and `host` when one
/// is still fresh, and a stale or absent one — with no probe already
/// running for this exact host — spawns [`ping_host_reachable`] on a
/// detached background thread; every call before that thread reports back,
/// including the one that spawned it, reads [`PingNetwork::Pending`] until
/// [`PING_PROBE_DEADLINE`] passes, then [`PingNetwork::Unreachable`]
/// without a second thread ever being spawned to race the first. At most
/// one resolver thread per plugin exists at any time, so a resolver that
/// never returns costs exactly one thread for as long as the outage lasts,
/// not one every [`PING_PROBE_TTL`]. [`PingNetwork::Unreachable`], however
/// it was reached, logs through [`note_unreachable`] before returning.
///
/// This is called every one-second tick for as long as a ping stays due —
/// neither call site advances `pinged_at` on a skip, so the state that would
/// normally suppress asking again (the shared floor, the renewal backoff)
/// never gets the chance to. What is *not* repeated every tick is the
/// resolve itself: the cache and the in-flight check above answer nearly
/// every one of those asks without spawning anything.
///
/// If the OS refuses the probe thread outright, this reads
/// [`PingNetwork::Reachable`] rather than leaving the plugin stuck — a
/// machine too starved of threads to spare one for this has bigger problems
/// than one skipped auto-ping — and `in_flight` is rolled back first so a
/// later call retries the spawn rather than reading `Pending` forever with
/// nothing left to clear it.
///
/// Both [`PingNetwork::Pending`] and [`PingNetwork::Unreachable`] read the
/// same way at both call sites: skip this plugin's ping for this tick,
/// touching neither `pinged_at` nor `LAST_RENEWED_FOR` — a ping that was due
/// stays due, and fires on whichever later tick finally sees
/// [`PingNetwork::Reachable`].
fn ping_network_gate(plugin_id: &str, host: Option<&str>) -> PingNetwork {
    let Some(host) = host else {
        return PingNetwork::Reachable;
    };
    let (answer, should_spawn) = {
        let mut guard = PING_PROBE.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard
            .get_or_insert_with(HashMap::new)
            .entry(plugin_id.to_string())
            .or_default();
        let (answer, spawn) = ping_probe_decision(state, host, Instant::now());
        if spawn {
            ping_probe_stamp(state, host);
        }
        (answer, spawn)
    };
    if answer == PingNetwork::Unreachable {
        note_unreachable(plugin_id, host);
    }
    if answer != PingNetwork::Pending {
        return answer;
    }
    if !should_spawn {
        return PingNetwork::Pending;
    }
    let probe_plugin_id = plugin_id.to_string();
    let probe_host = host.to_string();
    let spawned = std::thread::Builder::new().spawn(move || {
        let reachable = ping_host_reachable(&probe_host);
        {
            let mut guard = PING_PROBE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = guard
                .get_or_insert_with(HashMap::new)
                .get_mut(&probe_plugin_id)
            {
                // Only if this state still describes the host this probe
                // resolved — an `{option.<key>}` flip while the probe ran
                // means a newer probe, for the new host, may already have
                // overwritten it, and this stale answer must not clobber
                // that one.
                if state.host == probe_host {
                    state.in_flight = false;
                    state.started = None;
                    state.last = Some((Instant::now(), reachable));
                }
            }
        }
        if reachable {
            let mut down = PING_NET_DOWN.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(down) = down.as_mut() {
                down.remove(&(probe_plugin_id.clone(), probe_host.clone()));
            }
        } else {
            note_unreachable(&probe_plugin_id, &probe_host);
        }
    });
    if spawned.is_err() {
        let mut guard = PING_PROBE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = guard.get_or_insert_with(HashMap::new).get_mut(plugin_id) {
            state.in_flight = false;
            state.started = None;
        }
        return PingNetwork::Reachable;
    }
    PingNetwork::Pending
}

/// `(plugin_id, bin)` pairs [`ping_binary`] has already logged as having no
/// resolvable `[ping]` binary, so a manifest whose `bin` has vanished from
/// `PATH` gets one log line, not one every time it is asked about — the
/// same once-per-outage shape [`PING_NET_DOWN`] gives a host that does not
/// resolve, and keyed on the binary name for the identical reason: a
/// manifest that changes which binary it runs starts a new outage, not a
/// continuation of whatever the old name's absence already logged. Cleared
/// silently the next time [`find_bin`] finds that exact binary again.
static PING_BIN_MISSING: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);

/// Resolve `ping.bin` for `plugin_id`, deduping "binary not found" the same
/// once-per-outage way [`PING_NET_DOWN`] dedupes a host that does not
/// resolve. Called *before* either ping path changes any state at all.
///
/// For a renewal, that means before crediting it, recording `pinged_at`, or
/// logging that a lapsed token is about to be renewed — checking first,
/// rather than trying and undoing, is what keeps a manifest whose `bin` has
/// vanished from `PATH` from costing the "token has lapsed" log line and
/// two `config.json` writes on every one-second tick for as long as the
/// token stays lapsed (crediting and immediately undoing a credit, or
/// recording `pinged_at` and immediately restoring it, leaves no lasting
/// trace, but pays the same cost every single time regardless).
///
/// For the window ping, the state at stake is different — `pinged_at` there
/// is never restored, only ever set once per window (see that call site's
/// own comment) — so checking first is what stops a missing binary from
/// spending the window's one ping on a run that never happened, silencing
/// it until the window ends: a binary that reappears mid-window still gets
/// pinged before it does, not only at the next one.
fn ping_binary(plugin_id: &str, bin_name: &str) -> Option<std::path::PathBuf> {
    let key = (plugin_id.to_string(), bin_name.to_string());
    let mut guard = PING_BIN_MISSING.lock().unwrap_or_else(|e| e.into_inner());
    let missing = guard.get_or_insert_with(HashSet::new);
    match find_bin(bin_name) {
        Some(bin) => {
            missing.remove(&key);
            Some(bin)
        }
        None => {
            if note_missing(missing, key) {
                diag::line(format!("auto-ping: {bin_name} binary not found"));
            }
            None
        }
    }
}

/// One attempt at a renewal ping: resolve the binary, credit the surface,
/// record `now` as the plugin's last-pinged time, and ask [`spawn_hello`] to
/// run it.
///
/// [`ping_binary`] runs first, before anything else changes — see its own
/// doc for why: a lapsed token whose `[ping]` binary cannot be found must
/// cost one deduped log line total, not the "token has lapsed" line and two
/// `config.json` writes on every one-second tick for as long as it stays
/// missing. Returning `false` here, with nothing else touched, reads
/// exactly like the unreachable-host case the tick's own network gate
/// already handles the same way.
///
/// If the binary resolves but the attempt still never actually starts
/// (`spawn_hello` returns `false`, e.g. a thread the OS refused to hand
/// out), both are undone — the credit via [`uncredit_renewal`] (restoring
/// whatever [`RenewalRecord`] stood for this surface before
/// [`credit_renewal`] ran a moment ago), and `plugin_pinged_at` restored to
/// whatever it held on entry. Leaving it at `now` would silence the
/// *window* ping the tick loop tries right after this for a full
/// `PING_MIN_INTERVAL_SECS`, over a renewal attempt that never ran
/// anything. A run that *does* start and later fails is not undone here at
/// all — [`spawn_hello`] reports that outcome itself, asynchronously,
/// through [`report_renewal_outcome`], which spends part of the attempt's
/// own budget instead of erasing it.
///
/// `previous` — what [`uncredit_renewal`] restores if this attempt turns
/// out not to have started — comes from [`credit_renewal`]'s own return,
/// not a separate [`last_renewed_for`] read taken just before it: the two
/// must come from the same lock acquisition, or a [`report_renewal_outcome`]
/// landing on [`spawn_hello`]'s background thread in the gap between a
/// separate read and the credit would be invisible to a `previous` already
/// captured stale — and a later undo restoring that stale value would erase
/// the report's own update rather than the credit it was meant to undo.
///
/// Returns whether an attempt was made — the tick loop's own `if let` used
/// to run this inline; pulled out so a test can drive it without a live
/// `[ping]` process.
///
/// `spawn_hello` is handed `credited` itself, not `renewal` — its eventual
/// [`report_renewal_outcome`] call guards on the whole [`RenewalRecord`],
/// `attempts` included, so it has to be given back the exact value this
/// attempt was credited under, the same one passed to [`uncredit_renewal`]
/// on the line below.
fn run_renewal_ping(
    plugin_id: &str,
    ping: &manifest::PingConfig,
    surface_key: String,
    renewal: TokenRenewal,
    now: u64,
) -> bool {
    let Some(bin) = ping_binary(plugin_id, &ping.bin) else {
        return false;
    };
    let (previous, credited) = credit_renewal(&surface_key, renewal);
    diag::line(format!(
        "auto-ping: {plugin_id} token has lapsed, running {} to renew it (attempt {})",
        ping.bin, credited.attempts
    ));
    let spawned = pinged_at_while(plugin_id, now, || {
        spawn_hello(
            bin,
            ping.args.clone(),
            Some((surface_key.clone(), credited)),
        )
    });
    if !spawned {
        uncredit_renewal(&surface_key, credited, previous);
    }
    spawned
}

/// Record `plugin_id`'s ping timestamp for `now`, run `attempt`, and return
/// its answer — but with the prior timestamp restored when `attempt` answers
/// `false`. `false` from `spawn_hello` means the run never started (no working
/// directory, the OS refused a thread): a `pinged_at` left stamped anyway
/// would spend the window's one ping on nothing, silencing it until the
/// window ends, so the stamp is borrowed for the attempt rather than spent
/// on it. Used by every caller that pays for a ping out of `pinged_at` —
/// the one-second tick's window ping and `run_renewal_ping` — so the
/// read-stamp-restore sequence cannot drift between them.
fn pinged_at_while(plugin_id: &str, now: u64, attempt: impl FnOnce() -> bool) -> bool {
    let before = config::plugin_pinged_at(plugin_id);
    config::set_plugin_pinged_at(plugin_id, now);
    let ran = attempt();
    if !ran {
        config::set_plugin_pinged_at(plugin_id, before);
    }
    ran
}

/// [`pinged_at_while`] for one `[[window_ping]]` window's own record
/// (`config::plugin_window_pinged_at`) — the same borrow-then-restore, for
/// the same reason.
fn window_pinged_at_while(
    plugin_id: &str,
    window: &str,
    now: u64,
    attempt: impl FnOnce() -> bool,
) -> bool {
    let before = config::plugin_window_pinged_at(plugin_id, window);
    config::set_plugin_window_pinged_at(plugin_id, window, now);
    let ran = attempt();
    if !ran {
        config::set_plugin_window_pinged_at(plugin_id, window, before);
    }
    ran
}

// ── Registry: Check updates / Install / Update ───────────────────────────
//
// `src/plugin/registry.rs` is pure and hermetic except for its two network
// calls, `fetch_bytes` (`index.toml` itself and a manifest file, both
// undecoded — see its own docs for why: a signature or a sha256 is over the
// exact transport bytes, not a UTF-8 round-trip of them) and `fetch_text`
// (only the index's `.minisig` signature file, whose bytes are never hashed
// or compared against anything) — parsing/validating `index.toml`, resolving
// a manifest URL, sha256 verification, the lockfile, the installed-vs-registry
// diff, and the trust disclosure all live there and are unit-tested with zero
// network access. Everything below is this app's orchestration of those primitives:
// running the fetch on a background thread so it can never freeze the
// popover, driving the native two-pass trust dialog before a third-party
// manifest is ever written to disk, and the actual filesystem writes
// (`registry.rs` never writes a plugin manifest itself — see its own module
// docs).

/// The result of a background "Check updates" fetch+parse, crossing from the
/// worker thread to the UI thread over the `registry_tx`/`registry_rx`
/// channel set up in `main`. The two error variants carry no message of
/// their own — [`apply_registry_check`] renders a fixed, full user-facing
/// sentence for each (`registry-error`'s own doc comment in `ui/app.slint`
/// calls for exactly that: Rust picks the wording, Slint renders it
/// verbatim); the raw underlying error is only ever logged to stderr, for a
/// developer, not shown to the user.
enum RegistryCheckMsg {
    NetworkError,
    Malformed,
    /// The parsed index, paired with every installed manifest's on-disk
    /// sha256 — `(id, sha256, version)`, [`hash_installed_manifests`]'s own
    /// shape — computed on the same background thread as the fetch itself,
    /// not by [`apply_registry_check`] once this lands back on the UI
    /// thread: reading and hashing every installed manifest is exactly the
    /// filesystem work `fetch_registry_index`'s own doc promises never runs
    /// there. The third field is [`unparsable_manifest_files`]'s
    /// `(file-stem, error)` list, gathered on the same thread for the same
    /// reason.
    Success(
        RegistryIndex,
        Vec<(String, String, String)>,
        Vec<(String, String)>,
    ),
}

/// Sends a "Check updates" worker's result exactly once — on
/// [`RegistryCheckGuard::finish`] with the real [`RegistryCheckMsg`], or, if
/// the worker never got that far (a panic unwinding through it), a
/// synthesized [`RegistryCheckMsg::NetworkError`] on drop. Same idiom as
/// [`FetchGuard`] and [`RegistryGuard`], and for the same reason:
/// `registry_checking` is only ever cleared on the UI thread, when a message
/// arrives on `registry_rx` (see the drain loop in `run_fast_timer`) — it is
/// a `Rc<Cell<_>>`, not `Send`, so the worker thread cannot clear it
/// directly, and without this a worker that panics sends nothing, leaving
/// `registry_checking` `true` and every later "Check updates" click a silent
/// no-op for the rest of the session. `Builder::spawn` itself failing —
/// never reaching this guard at all — is the one failure it cannot cover;
/// its own call site handles that the same way `spawn_plugin_fetch` does.
///
/// Same caveat as [`FetchGuard`]/[`RegistryGuard`]: this only runs under
/// unwinding, which this crate's release profile allows (`Cargo.toml` does
/// not set `panic = "abort"`).
struct RegistryCheckGuard {
    /// Taken by whichever of [`RegistryCheckGuard::finish`] and `drop` runs
    /// first, so the result is sent exactly once and the guard still drops
    /// normally either way.
    tx: Option<mpsc::Sender<RegistryCheckMsg>>,
}

impl RegistryCheckGuard {
    fn finish(mut self, msg: RegistryCheckMsg) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(msg);
        }
    }
}

impl Drop for RegistryCheckGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            if std::thread::panicking() {
                diag::line(
                    "check-updates: worker panicked, reporting it as unreachable".to_string(),
                );
            }
            let _ = tx.send(RegistryCheckMsg::NetworkError);
        }
    }
}

/// The signature file that goes with an index, by minisign's convention:
/// the index's own URL with `.minisig` on the end.
fn signature_url(index_url: &str) -> String {
    format!("{index_url}.minisig")
}

/// Fetch `url` and parse it as an `index.toml` — the whole background-thread
/// body of `check-updates`. Never touches the UI or the filesystem itself;
/// safe to run off the calling thread. `installed` is carried straight
/// through to [`RegistryCheckMsg::Success`] unexamined — the caller has
/// already computed it, on this same background thread, with
/// [`hash_installed_manifests`], before calling this.
///
/// The signature is checked **before** the index is parsed, once a key is
/// pinned: an index this app will not vouch for will never be read for what
/// it says about itself, so nothing downstream — not a version comparison,
/// not a manifest URL, not a `sha256` — will ever come from bytes whose
/// publisher is in doubt. Today [`signature::REGISTRY_PUBLIC_KEY`] is `None`,
/// so [`signature::verify_index`] answers `Unverifiable` for every index and
/// this still parses it — logged, not refused, on every single check (see the
/// `Unverifiable` arm below). Everything downstream is unchanged either way;
/// the check is a gate in front of them, never a substitute for one.
fn fetch_registry_index(
    url: &str,
    installed: Vec<(String, String, String)>,
    broken: Vec<(String, String)>,
) -> RegistryCheckMsg {
    // Fetched as bytes rather than text, because a signature is over the
    // bytes a server sent and nothing else. Decoding first and verifying the
    // decoded form would check a signature over something the publisher never
    // signed — the same argument `registry::fetch_bytes` already makes for a
    // manifest's sha256, and it applies here for the same reason.
    match registry::fetch_bytes(url) {
        Ok(raw) => {
            // "Not published" and "could not be fetched" are different
            // answers, and only the first is what this check is against. A
            // 404 is the registry saying it publishes no signature; anything
            // else is a network event, and reporting it as a malformed index
            // would blame the publisher for the reader's bad minute — and
            // hand anyone who can drop one request the power to make an
            // honest registry look corrupt.
            let signature = match registry::fetch_text(&signature_url(url)) {
                Ok(text) => Some(text),
                Err(e) if e.is_not_found() => None,
                Err(e) => {
                    if signature::REGISTRY_PUBLIC_KEY.is_some() {
                        diag::line(format!(
                            "check-updates: could not fetch the signature for \
                             {url}: {e}"
                        ));
                        return RegistryCheckMsg::NetworkError;
                    }
                    None
                }
            };
            match signature::verify_index(&raw, signature.as_deref()) {
                Ok(signature::Verification::Signed) => {}
                Ok(signature::Verification::Unverifiable) => {
                    // Said on every check, not once at startup: a check that
                    // is off is only safe while it is visible that it is off.
                    diag::line(format!(
                        "check-updates: this build pins no registry public key, \
                         so nothing about who published {url} was verified"
                    ));
                }
                Err(e) => {
                    diag::line(format!("check-updates: refusing {url}: {e}"));
                    return RegistryCheckMsg::Malformed;
                }
            }
            // Only now is it read for what it says about itself.
            let text = match String::from_utf8(raw) {
                Ok(text) => text,
                Err(e) => {
                    diag::line(format!("check-updates: {url} is not UTF-8: {e}"));
                    return RegistryCheckMsg::Malformed;
                }
            };
            match RegistryIndex::from_str(&text) {
                Ok(index) => RegistryCheckMsg::Success(index, installed, broken),
                Err(e) => {
                    diag::line(format!(
                        "check-updates: index.toml failed to parse ({url}): {e}"
                    ));
                    RegistryCheckMsg::Malformed
                }
            }
        }
        Err(e) => {
            diag::line(format!("check-updates: network error fetching {url}: {e}"));
            RegistryCheckMsg::NetworkError
        }
    }
}

/// One successful "Check updates" folded into what the UI needs: which
/// already-installed plugins have an update (id → (available version,
/// has-local-edits)), and one [`RegistryPluginRow`] per not-yet-installed
/// plugin — the pure core of [`apply_registry_check`]'s success path, kept
/// separate so the diff→row mapping is unit-testable on fixtures without a
/// plugins directory or a running `AppWindow`.
struct RegistryDiff {
    updates: HashMap<String, (String, bool)>,
    new_rows: Vec<RegistryPluginRow>,
}

/// Fold [`registry::diff_installed`]'s per-entry states into a
/// [`RegistryDiff`]. `installed` and `lockfile` are exactly
/// `diff_installed`'s own parameters — see that function's doc comment for
/// their contract (byte-exact `current_file_sha256` in particular).
///
/// `RegistryDiff` carries no running counts of its own: a `Vec` and a
/// `HashMap` keyed by an id `index.plugins` never repeats (registry ids are
/// unique at parse time) are already their own counts, so a caller wanting
/// "how many" reads `.len()` off whichever collection it means rather than
/// trusting a third field to have been kept in step with the two that
/// actually hold the rows.
/// `broken` is [`unparsable_manifest_files`]'s `(file stem, error)` list —
/// a `<stem>.toml` sitting in the plugins dir that no parse could read. When
/// an index entry's id matches one, its Install click is doomed from the
/// start (`install_write` refuses to clobber that file), so the row carries
/// the parse error and the `Failed` status — a Retry the user can still try
/// after removing the file — instead of an Install button that only ever
/// errors with "already exists".
fn fold_registry_diff(
    index: &RegistryIndex,
    installed: &[(String, String, String)],
    lockfile: &registry::RegistryLockState,
    broken: &[(String, String)],
) -> RegistryDiff {
    let states = registry::diff_installed(index, installed, lockfile);
    let mut diff = RegistryDiff {
        updates: HashMap::new(),
        new_rows: Vec::new(),
    };
    for (entry, state) in index.plugins.iter().zip(states.iter()) {
        match state {
            RegistryPluginState::New => {
                let mut row = registry_entry_row(entry);
                if let Some((_, msg)) = broken.iter().find(|(stem, _)| *stem == entry.id) {
                    row.status = InstallStatus::Failed;
                    row.error = ss(format!(
                        "the installed {stem}.toml cannot be read — {msg}. \
                         Remove or fix that file to install this plugin.",
                        stem = entry.id,
                        msg = sanitize_trust_item(msg),
                    ));
                }
                diff.new_rows.push(row);
            }
            RegistryPluginState::UpdateAvailable { overwrite_safe, .. } => {
                diff.updates
                    .insert(entry.id.clone(), (entry.version.clone(), !overwrite_safe));
            }
            RegistryPluginState::UpToDate { .. } => {}
        }
    }
    diff
}

/// One not-yet-installed registry entry as a `registry-new` row:
/// `InstallStatus::Available` with no error — [`set_registry_row_status`] is
/// what moves it to installing/failed once the user actually clicks Install.
///
/// `name`/`description`/`version` come from `index.toml` on whatever host
/// serves this registry, not from the manifest being installed — a registry
/// entry is remote input, the same untrusted class
/// [`tickover::plugin::sanitize_provider_text`] exists for, and every field
/// gets its control/bidi stripping here, not only the two
/// `RegistryIndex::validate` happened to check first.
///
/// `name` and `version` go through `sanitize_provider_text` itself, capped
/// at [`tickover::plugin::PROVIDER_TEXT_MAX_CHARS`] (64) — the same 64
/// `validate` already enforces via
/// [`registry::REGISTRY_NAME_MAX_CHARS`]/[`registry::REGISTRY_VERSION_MAX_CHARS`].
/// On validated input that cap never actually fires, so the sanitiser only
/// ever repeats a check `validate`'s own `refuse_control_chars` already
/// made: nothing control, invisible or directional is left to strip, and
/// with the string already under the cap, nothing is left to cut either —
/// in particular, it cannot turn a non-empty `version` into `""`. That
/// matters past this row too: [`apply_update_badge`] sanitises
/// `available_version` the same way, and `""` there would hide the whole
/// update sub-row behind `if p.available-version != ""` in `ui/app.slint`.
/// That agreement is not left to this comment alone: `registry` asserts
/// both caps against `PROVIDER_TEXT_MAX_CHARS` at compile time, so a
/// widened validator cap left unmatched here fails the build instead of
/// quietly handing this sink text longer than the cap it was sized for.
///
/// `description` does not share that identity: `validate` lets it run to
/// `registry::REGISTRY_DESCRIPTION_MAX_CHARS` (256), four times
/// `PROVIDER_TEXT_MAX_CHARS`'s 64, since it is a one-line summary rather
/// than a caption. [`registry::sanitize_description`] applies the same
/// control/bidi stripping at that field's own cap instead of
/// `sanitize_provider_text`'s, ending in `…` rather than cutting silently on
/// whatever is past it — reachable only through a caller that skips
/// `validate`, since `validate` itself never lets a description this sees
/// run past its own cap in the first place.
fn registry_entry_row(entry: &RegistryEntry) -> RegistryPluginRow {
    RegistryPluginRow {
        id: ss(&entry.id),
        name: ss(tickover::plugin::sanitize_provider_text(&entry.name)),
        version: ss(tickover::plugin::sanitize_provider_text(&entry.version)),
        description: ss(registry::sanitize_description(
            entry.description.as_deref().unwrap_or_default(),
        )),
        status: InstallStatus::Available,
        error: ss(""),
    }
}

/// Read and sha256-hash every installed manifest in `dir` that `installed`
/// (an `(id, version)` pair per plugin — `apply_registry_check`'s caller
/// snapshots this off `plugins` before spawning) names — the file I/O
/// [`fold_registry_diff`] needs its byte-exact hash for ([`registry::
/// diff_installed`]'s own doc comment: never a re-serialization), pulled out
/// so it can run entirely on the "Check updates" worker thread rather than on
/// the UI thread once the result lands back on it.
/// Stands in for the sha256 of a manifest file that could not be read or
/// found this run. Deliberately not 64 hex digits, so it can never compare
/// equal to a recorded `origin_sha256` — the row then reads as
/// installed-with-local-edits (or an unsafe update) rather than `New`, which
/// is the failure this exists to prevent: dropping the id entirely would
/// have "Check updates" offer *Install* for a plugin that is installed, and
/// the install would write a second file under `<id>.toml` beside the one
/// the loader found it in (the file was located by parsed id, not by
/// filename — see [`find_plugin_manifest_path`]).
const UNREADABLE_MANIFEST_SHA: &str = "unreadable";

fn hash_installed_manifests(
    dir: &std::path::Path,
    installed: &[(String, String)],
) -> Vec<(String, String, String)> {
    installed
        .iter()
        .map(|(id, version)| {
            let sha = find_plugin_manifest_path(dir, id)
                .and_then(|path| {
                    // Bounded and FIFO-safe, the same as every other manifest read:
                    // this path came out of the plugins folder, exactly as reachable
                    // by another program as any third-party manifest is.
                    tickover::plugin::read_regular_file(
                        &path,
                        tickover::plugin::SMALL_FILE_MAX_BYTES,
                    )
                    .map(|text| registry::sha256_hex(text.as_bytes()))
                })
                .unwrap_or_else(|| UNREADABLE_MANIFEST_SHA.to_string());
            (id.clone(), sha, version.clone())
        })
        .collect()
}

/// The `*.toml` files in `dir` that exist but did not load, as
/// `(file stem, parse error)` pairs — the stem doubles as the id an
/// Install click would write under ([`install_write`] always targets
/// `<id>.toml`), which is the only link a file that cannot declare its
/// own id can offer. Surfaced so a registry row can say *why* its Install
/// would fail: `install_write` refuses to clobber an existing file, so a
/// `New` row for an id whose `<id>.toml` sits unreadable on disk is a
/// button that can only ever error.
fn unparsable_manifest_files(dir: &std::path::Path) -> Vec<(String, String)> {
    manifest::load_dir(dir)
        .into_iter()
        .filter_map(|result| match result {
            Ok(_) => None,
            Err((path, msg)) => Some((
                path.file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                msg,
            )),
        })
        .collect()
}
/// statuses render a fixed sentence (`registry-error`); a successful fetch
/// diffs the installed-manifest hashes [`hash_installed_manifests`] already
/// computed, off this thread, against the index, then rebuilds the plugin
/// manager's update badges and the "available from registry" list. A
/// network/parse failure deliberately leaves whatever [`RegistryIndex`] is
/// already sitting in `registry_index_cache` alone, rather than throwing
/// away an otherwise-still-valid install/update target over a transient
/// blip.
fn apply_registry_check(
    app: &AppWindow,
    msg: RegistryCheckMsg,
    plugins: &Plugins,
    plugin_model: &PluginRows,
    registry_model: &RegistryRows,
    registry_index_cache: &RegistryIndexCache,
    last_registry_check: &Rc<Cell<Option<u64>>>,
) {
    match msg {
        RegistryCheckMsg::NetworkError => {
            app.set_registry_status(RegistryStatus::ErrNetwork);
            app.set_registry_error(ss("Registry unreachable — check your connection"));
        }
        RegistryCheckMsg::Malformed => {
            app.set_registry_status(RegistryStatus::ErrMalformed);
            // Three different failures collapse into this one variant — a
            // signature this build refuses, bytes that are not UTF-8, and an
            // `index.toml` that doesn't parse — and none of them says which
            // to the user, only to the log (see `RegistryCheckMsg`'s own doc
            // comment for why). "Failed to parse" would name only the third.
            app.set_registry_error(ss(
                "Registry index rejected — see the diagnostic log for the reason",
            ));
        }
        RegistryCheckMsg::Success(index, installed, broken) => {
            let lockfile = registry::load_lockfile(&registry::lockfile_path());
            let diff = fold_registry_diff(&index, &installed, &lockfile, &broken);
            // Read before `diff.updates`/`diff.new_rows` are moved out below
            // — `RegistryDiff` no longer carries its own running counts (see
            // `fold_registry_diff`'s own doc), so this is where the two
            // collections it built are the counts.
            let (update_count, new_count) = (diff.updates.len(), diff.new_rows.len());

            // Rebuild every plugin row from a clean slate (this also
            // re-aligns the model's length/order with `plugins`), then layer
            // the update badge on top of whichever rows `diff` found one
            // for — see `plugin_row`'s own doc comment on why a plain
            // rebuild elsewhere in this file (add/remove/toggle) is allowed
            // to drop a still-pending badge until the next manual check.
            let plugins_ref = plugins.borrow();
            refresh_plugins_model(plugin_model, &plugins_ref);
            for (i, m) in plugins_ref.iter().enumerate() {
                let Some((available, has_local_edits)) = diff.updates.get(&m.id) else {
                    continue;
                };
                let Some(mut row) = plugin_model.row_data(i) else {
                    continue;
                };
                apply_update_badge(&mut row, available, *has_local_edits);
                plugin_model.set_row_data(i, row);
            }

            registry_model.set_vec(diff.new_rows);
            *registry_index_cache.borrow_mut() = Some(index);

            last_registry_check.set(Some(now_unix()));
            app.set_registry_checked_at(ss(relative_checked_at(0)));

            if update_count == 0 && new_count == 0 {
                app.set_registry_status(RegistryStatus::UpToDate);
            } else {
                app.set_registry_summary(ss(registry_summary(update_count, new_count)));
                app.set_registry_status(RegistryStatus::Results);
            }
        }
    }
}

/// Write one `fold_registry_diff` update entry's badge onto an already-built
/// `PluginRow` — pulled out of `apply_registry_check`'s loop so it can be
/// pinned by a test without an `AppWindow`, the way `registry_entry_row`
/// pins the not-yet-installed row's own sinks.
///
/// `available` is `entry.version` off the registry index — remote input the
/// same way the not-yet-installed row's `name`/`description`/`version` are —
/// and this row's Chip draws it beside `current_version` with no width bound
/// of its own.
fn apply_update_badge(row: &mut PluginRow, available: &str, has_local_edits: bool) {
    row.available_version = ss(tickover::plugin::sanitize_provider_text(available));
    row.has_local_edits = has_local_edits;
}

/// The `registry-summary` text for `RegistryStatus::Results` — the fixed
/// template `"N update, M new"`, omitting whichever half is zero. `"update"`
/// deliberately never pluralizes: the template is literal — `"N update"` for
/// any N, and `"N new"` — with no plural form, rather than guessing one.
fn registry_summary(update_count: usize, new_count: usize) -> String {
    match (update_count, new_count) {
        (0, 0) => String::new(),
        (updates, 0) => format!("{updates} update"),
        (0, new) => format!("{new} new"),
        (updates, new) => format!("{updates} update, {new} new"),
    }
}

/// `registry-checked-at`'s relative-time text ("just now" / "2m ago" / …),
/// bucketed from `elapsed_secs` since the last successful check. Slint
/// prepends "· checked " itself (see the property's own doc comment in
/// `ui/app.slint`) — this only ever returns the bare relative phrase.
fn relative_checked_at(elapsed_secs: u64) -> String {
    if elapsed_secs < 60 {
        "just now".to_string()
    } else if elapsed_secs < 3600 {
        format!("{}m ago", elapsed_secs / 60)
    } else if elapsed_secs < 86400 {
        format!("{}h ago", elapsed_secs / 3600)
    } else {
        format!("{}d ago", elapsed_secs / 86400)
    }
}

/// Find and update one `registry-new` row's `status`/`error` by id — used to
/// move a row through `Available` → `Installing` → `Failed`, or back to
/// `Available` on a user Cancel. A no-op if `id` isn't (or is no longer) in
/// the list, e.g. a stale message landing after the row was already removed.
fn set_registry_row_status(model: &RegistryRows, id: &str, status: InstallStatus, error: &str) {
    for i in 0..model.row_count() {
        let Some(mut row) = model.row_data(i) else {
            continue;
        };
        if row.id == id {
            row.status = status;
            row.error = ss(error);
            model.set_row_data(i, row);
            return;
        }
    }
}

/// Drop one `registry-new` row by id — called once an Install actually lands
/// (the plugin is no longer "available", it's installed).
fn remove_registry_new_row(model: &RegistryRows, id: &str) {
    for i in 0..model.row_count() {
        let Some(row) = model.row_data(i) else {
            continue;
        };
        if row.id == id {
            model.remove(i);
            return;
        }
    }
}

/// Find and update one installed plugin's `update-status`/`update-error` by
/// id — mirrors [`set_registry_row_status`], but looks the row up by index
/// into `plugins` (`plugin_model`'s rows are always the same length/order as
/// `plugins`, see [`refresh_plugins_model`]) rather than by scanning
/// `PluginRow.id`, since that index is already the cheap, obvious lookup
/// every other per-plugin mutation in this file uses.
fn set_plugin_update_status(
    plugin_model: &PluginRows,
    plugins: &Plugins,
    id: &str,
    status: UpdateStatus,
    error: &str,
) {
    let Some(i) = plugins.borrow().iter().position(|m| m.id == id) else {
        return;
    };
    let Some(mut row) = plugin_model.row_data(i) else {
        return;
    };
    row.update_status = status;
    row.update_error = ss(error);
    plugin_model.set_row_data(i, row);
}

/// Which UI action produced an [`InstallOutcome`] — carried alongside it
/// (rather than splitting into two channels) so Install and Update share one
/// background fetch+verify function ([`fetch_and_verify_manifest`]) and one
/// drain loop; only [`handle_install_outcome`] branches on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Install,
    Update,
}

/// The result of fetching + sha256-verifying one registry manifest
/// ([`fetch_and_verify_manifest`]), crossing from the background thread to
/// the UI thread. `Failed` covers every step before a verified manifest
/// exists — URL resolution, the network fetch, a sha256 mismatch, or a
/// verified-but-unparseable manifest (`registry::verify_and_prepare`'s own
/// contract: hash-check first, parse second) — nothing is ever written to
/// disk in that case. `manifest` is boxed: `PluginManifest` is large enough
/// that an inlined `Ready` variant would otherwise force the same stack/heap
/// footprint onto every `Failed` value too. `base_url` is the registry
/// this manifest was actually resolved and fetched against — carried so
/// `handle_install_outcome` records *that* origin in the lockfile rather than
/// [`DEFAULT_REGISTRY_URL`] on the unstated assumption that it is always the
/// one a fetch ran against; today it is the only registry this app knows how
/// to check, but the two are no longer the same fact by construction.
enum InstallOutcome {
    Failed(String),
    Ready {
        raw_bytes: Vec<u8>,
        manifest: Box<PluginManifest>,
        sha_hex: String,
        base_url: String,
    },
}

/// Sends an install/update worker's result exactly once — [`RegistryGuard::finish`]
/// with the real [`InstallOutcome`], or, if the worker never got that far (a
/// panic unwinding through it), a synthesized [`InstallOutcome::Failed`] on
/// drop. Built *inside* the spawned closure, same as [`FetchGuard`] and for
/// the same reason: `registry_busy` is only ever cleared on the UI thread,
/// when a message for the id arrives (see `main`'s install/update drain
/// loop) — it is an `Rc<RefCell<_>>`, not `Send`, so the worker thread cannot
/// touch it directly, and without this a worker that panics sends nothing,
/// leaving the id in `registry_busy` forever and every later Install/Update
/// click for it a silent no-op. `Builder::spawn` itself failing — never
/// reaching this guard at all — is the one failure it cannot cover; its own
/// call sites handle that the same way [`spawn_plugin_fetch`] does.
///
/// Same caveat as [`FetchGuard`]: this only runs under unwinding. This
/// crate's release profile does not set `panic = "abort"`, so a panic on the
/// worker thread unwinds and reaches `drop` in the shipped binary the same
/// way it does under `cargo test`.
struct RegistryGuard {
    kind: PendingKind,
    /// Taken by whichever of [`RegistryGuard::finish`] and `drop` runs first,
    /// so the id, needed either way, is still there for the one that runs
    /// second to find nothing left to send.
    entry: Option<RegistryEntry>,
    tx: Option<mpsc::Sender<(PendingKind, RegistryEntry, InstallOutcome)>>,
}

impl RegistryGuard {
    fn finish(mut self, outcome: InstallOutcome) {
        if let (Some(tx), Some(entry)) = (self.tx.take(), self.entry.take()) {
            let _ = tx.send((self.kind, entry, outcome));
        }
    }
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        // `tx`/`entry` still being `Some` here means `finish` never ran —
        // today that only happens on a panic, so the two branches below stay
        // in step. Only the log line actually asks `thread::panicking()`;
        // the outcome sent to the UI always reads "worker panicked" once
        // this branch is reached at all. A future early return that skips
        // `finish` without panicking would land here too and report a panic
        // that never happened — nothing today takes that path, but nothing
        // stops one from being added without noticing this asymmetry.
        if let (Some(tx), Some(entry)) = (self.tx.take(), self.entry.take()) {
            if std::thread::panicking() {
                diag::line(format!(
                    "{}: install/update worker panicked, reporting it as failed",
                    entry.id
                ));
            }
            let _ = tx.send((
                self.kind,
                entry,
                InstallOutcome::Failed("install/update worker panicked".to_string()),
            ));
        }
    }
}

/// The network+verification half of install/update — resolve the entry's
/// manifest URL against `base_url`, fetch its raw bytes (via
/// [`registry::fetch_bytes`], never `fetch_text` — sha256 must be computed
/// over the exact transport bytes, and `fetch_text`'s `into_string` would
/// UTF-8-decode them first), then sha256-verify them against `entry.sha256`
/// before ever parsing (see `registry::verify_and_prepare`'s own contract),
/// and finally check the parsed manifest's own `id` against `entry.id` (see
/// [`verify_manifest_id_matches_entry`]) before ever calling this a `Ready`
/// result — a mismatch here means either a honest-but-buggy or an outright
/// dishonest registry (an entry that downloads a manifest declaring a
/// *different* id than the one it was listed under), and must never reach
/// the trust dialog or a disk write under either id. Runs entirely on a
/// background thread (see `on_install_plugin`/`on_update_plugin`); its
/// result crosses back to the UI thread for the trust dialog and the actual
/// write, neither of which may happen off it.
fn fetch_and_verify_manifest(base_url: &str, entry: &RegistryEntry) -> InstallOutcome {
    let manifest_url = match registry::resolve_manifest_url(base_url, &entry.manifest) {
        Ok(u) => u,
        Err(e) => return InstallOutcome::Failed(e),
    };
    let raw_bytes = match registry::fetch_bytes(&manifest_url) {
        Ok(b) => b,
        Err(e) => return InstallOutcome::Failed(e.to_string()),
    };
    match registry::verify_and_prepare(&raw_bytes, &entry.sha256) {
        Ok((manifest, sha_hex)) => match verify_manifest_id_matches_entry(&manifest, entry) {
            Ok(()) => InstallOutcome::Ready {
                raw_bytes,
                manifest: Box::new(manifest),
                sha_hex,
                base_url: base_url.to_string(),
            },
            Err(e) => InstallOutcome::Failed(e),
        },
        Err(e) => InstallOutcome::Failed(e),
    }
}

/// Defense-in-depth against a honest-but-buggy or outright dishonest
/// registry: check that a freshly-downloaded manifest's own declared `id`
/// matches the registry entry it was installed/updated *from* (`entry.id`,
/// the id the user actually clicked Install/Update on). Without this check,
/// clicking Install on an entry listed as `"gemini"` whose manifest actually
/// declares `id = "claude"` would write `claude.toml` (every write path
/// keys off the *parsed* manifest's own id, not the entry's) while the
/// `"gemini"` row silently vanishes off `registry-new` as if it had been
/// installed; an Update would overwrite `gemini.toml` with content
/// declaring `id = "claude"` — a duplicate id the moment `manifest::load_dir`
/// next scans the plugins directory. Enforcing this here (before the trust
/// dialog or any write, from within [`fetch_and_verify_manifest`]) means an
/// install always ends up writing under `entry.id` (guaranteed `==
/// manifest.id` past this check) and an update always keeps overwriting the
/// id the user actually clicked.
fn verify_manifest_id_matches_entry(
    manifest: &PluginManifest,
    entry: &RegistryEntry,
) -> Result<(), String> {
    if manifest.id != entry.id {
        return Err(format!(
            "manifest id mismatch: registry lists \"{}\" but the downloaded manifest declares \"{}\"",
            entry.id, manifest.id
        ));
    }
    Ok(())
}

/// Write a freshly-verified registry manifest for a *new* install:
/// `<dir>/<id>.toml`, refusing to clobber an existing file — including the
/// canonical-containment check via [`plugin_manifest_target`]. `id` is the
/// *parsed* manifest's own id — [`verify_manifest_id_matches_entry`]
/// guarantees this is always the same string as the registry entry's own
/// `id` (the one the user actually clicked Install on) by the time this is
/// called, so an install always ends up writing under the id shown in the UI
/// — this is what ends up on disk and is what every later reload/diff
/// addresses the plugin by.
///
/// Writes through [`write_via_temp`] — never a bare `open().create_new()` on
/// `target` itself, which would leave a disk-full or a crash partway through
/// `write_all` sitting on a truncated manifest that a *second* attempt's own
/// `create_new` would then refuse to touch: a bad write permanently stuck
/// rather than retried. The temp file is renamed over `target` only once it
/// holds every byte, and only when nothing is there already — the same
/// existence check `add-plugin`'s own inline write leans on `create_new` for
/// directly (see its own comment on why that shape is TOCTOU-safe there);
/// here the check is a plain `symlink_metadata` read immediately before the
/// `rename`, not the rename's own atomicity — `rename` replaces whatever
/// directory entry is at `target` at that instant (a symlink included, as
/// the entry itself, never through it) rather than opening and writing
/// through one, so the residual race this leaves is "another process created
/// an ordinary file at this exact path in the instant between the check and
/// the rename", not "an attacker's symlink gets written through" — the same
/// risk [`update_write`]'s unconditional rename already accepts for a target
/// it means to overwrite anyway.
fn install_write(dir: &std::path::Path, id: &str, raw_bytes: &[u8]) -> Result<(), String> {
    let target = plugin_manifest_target(dir, id)
        .ok_or_else(|| format!("plugin id \"{id}\" is not a valid filename"))?;
    write_via_temp(&target, raw_bytes, |target| {
        if target.symlink_metadata().is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} already exists", target.display()),
            ));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())
}

/// Overwrite an already-installed plugin's manifest with a freshly-verified
/// update. `id` is the *installed* plugin's own id (the one the Update click
/// carried, looked up via [`find_plugin_manifest_path`]) rather than the
/// freshly-downloaded manifest's own id — belt-and-braces alongside
/// [`verify_manifest_id_matches_entry`] (which already guarantees the two
/// agree by the time this is called): this function still never trusts the
/// downloaded manifest's id to name the file it's replacing, so a future
/// regression that weakens that guarantee can't silently overwrite the
/// wrong file. Writes through [`write_via_temp`] (an extension other than
/// `.toml`, so `manifest::load_dir`'s glob can never pick up a half-written
/// file) then atomically renames it over the target — never a direct
/// in-place write, which a reload racing this write could observe
/// half-written. `create_new`, like `install_write` — never
/// `create().truncate()`, which would follow a symlink planted on the
/// predictable temp path and overwrite whatever is on the other end, outside
/// this directory entirely (see [`write_via_temp`]'s own doc). No check
/// before the rename — unlike `install_write`, this means to overwrite
/// whatever is at `target`.
fn update_write(dir: &std::path::Path, id: &str, raw_bytes: &[u8]) -> Result<(), String> {
    let target = find_plugin_manifest_path(dir, id)
        .ok_or_else(|| format!("no installed manifest file found for id \"{id}\""))?;
    write_via_temp(&target, raw_bytes, |_| Ok(())).map_err(|e| e.to_string())
}

/// Whether it is still safe for [`handle_install_outcome`] to run
/// `update_write` over the file it is about to replace. `recorded_sha256` is
/// the lockfile's `origin_sha256` for this id, if any; `current_sha256` is
/// what's on disk right now, recomputed immediately before the write. `None`
/// (no lockfile entry) means true unconditionally — nothing recorded to
/// compare against, which is exactly the plugin-installed-by-hand-or-before-
/// the-lockfile-existed case `registry::diff_installed` already offers as an
/// update regardless of local edits; refusing here too would make such a
/// plugin permanently un-updatable through this button. A recorded value
/// that still matches means nothing changed since "Check updates" looked;
/// a mismatch means a hand-edit (or anything else) landed on the file during
/// the network fetch and trust-dialog wait between that check and this write
/// actually reaching disk, and overwriting it now would discard that edit
/// silently — the one gap `has_local_edits` warns about at check time but
/// cannot, by itself, catch happening later.
fn update_target_unchanged(recorded_sha256: Option<&str>, current_sha256: &str) -> bool {
    recorded_sha256.is_none_or(|recorded| recorded.eq_ignore_ascii_case(current_sha256))
}

/// Sanitise `message` with `sanitize_trust_item` — not `sanitize_provider_text`,
/// since a failure this reaches is a sentence, not a caption, and the
/// label-sized cap would cut one mid-word with nothing to say so — then mark
/// `entry_id`'s row `Failed` with it on whichever model `kind` names.
/// [`handle_install_outcome`] reaches this from two unrelated places that
/// both fold in text this app didn't author itself: a validator refusal
/// quoting a manifest's own offending text, and an `install_write`/
/// `update_write` error — an `io::Error` folded in with `.to_string()` on
/// most paths, but "plugin id ... is not a valid filename" or "no installed
/// manifest file found for id ..." on the two that fail before any I/O is
/// attempted. Neither place is any more this app's own text than the other,
/// so both get the same cap and the same control/bidi strip before either
/// row shows them.
/// Always returns `false`, matching [`handle_install_outcome`]'s own "no
/// manifest was written" contract for every path through it that isn't a
/// landed write.
fn fail_pending_row(
    kind: PendingKind,
    entry_id: &str,
    plugins: &Plugins,
    plugin_model: &PluginRows,
    registry_model: &RegistryRows,
    message: &str,
) -> bool {
    let message = sanitize_trust_item(message);
    match kind {
        PendingKind::Install => {
            set_registry_row_status(registry_model, entry_id, InstallStatus::Failed, &message)
        }
        PendingKind::Update => set_plugin_update_status(
            plugin_model,
            plugins,
            entry_id,
            UpdateStatus::Failed,
            &message,
        ),
    }
    false
}

/// Apply one install/update's fetch+verify result: run the trust dialog when
/// `analyze_trust` requires it, write the verified bytes to disk, record
/// provenance in the lockfile, and (for an install) drop the plugin off
/// `registry-new`. Returns `true` iff a manifest was actually written —
/// the caller (the install/update drain loop in `main`'s fast timer) uses
/// that to decide whether to `reload_and_fetch` and refresh the provider
/// list/tray, mirroring how a landed plugin fetch drives the same refresh.
/// `false` for every failure and for a user Cancel — nothing was written
/// either way.
fn handle_install_outcome(
    kind: PendingKind,
    entry: RegistryEntry,
    outcome: InstallOutcome,
    plugins: &Plugins,
    plugin_model: &PluginRows,
    registry_model: &RegistryRows,
) -> bool {
    let (raw_bytes, manifest, sha_hex, base_url) = match outcome {
        InstallOutcome::Failed(err) => {
            diag::line(format!("{kind:?} \"{}\": {err}", entry.id));
            // `err` can be a validator refusal (`PluginManifest::validate`'s
            // own messages embed the manifest's offending text verbatim —
            // a `client.bins` entry, a service name, a path) — untrusted the
            // same way `registry_entry_row`'s `name`/`description` are.
            // `fail_pending_row` is the sanitiser for this and one other
            // path below that folds in text this app didn't author either.
            return fail_pending_row(kind, &entry.id, plugins, plugin_model, registry_model, &err);
        }
        InstallOutcome::Ready {
            raw_bytes,
            manifest,
            sha_hex,
            base_url,
        } => (raw_bytes, manifest, sha_hex, base_url),
    };

    let allowed_hosts = all_allowed_hosts(&manifest);
    let disclosure = registry::analyze_trust(&manifest, registry::TRUSTED_HOSTS);
    let approved = !disclosure.requires_approval
        || show_trust_dialog(&manifest.id, &disclosure, &allowed_hosts);
    if !approved {
        match kind {
            PendingKind::Install => {
                set_registry_row_status(registry_model, &entry.id, InstallStatus::Available, "")
            }
            PendingKind::Update => {
                set_plugin_update_status(plugin_model, plugins, &entry.id, UpdateStatus::Idle, "")
            }
        }
        return false;
    }

    let dir = seed::plugins_dir();
    let lock_path = registry::lockfile_path();
    let mut lock = registry::load_lockfile(&lock_path);

    if kind == PendingKind::Update {
        // Recomputed now, immediately before the write, rather than trusted
        // from whatever "Check updates" saw: that check can be arbitrarily
        // old by the time a background fetch, sha256 verification and a
        // possible trust dialog all finish. `None` here — no readable
        // installed file — is left for `update_write` itself to report
        // ("no installed manifest file found for id"); this only refuses a
        // write when there IS a file and it no longer matches the lockfile.
        let current_sha256 = find_plugin_manifest_path(&dir, &entry.id).and_then(|path| {
            tickover::plugin::read_regular_file(&path, tickover::plugin::SMALL_FILE_MAX_BYTES)
                .map(|text| registry::sha256_hex(text.as_bytes()))
        });
        if let Some(current_sha256) = current_sha256 {
            let recorded = lock.get(&entry.id).map(|e| e.origin_sha256.as_str());
            if !update_target_unchanged(recorded, &current_sha256) {
                let msg = "the installed file changed since the last check — not overwriting it";
                diag::line(format!("{kind:?} \"{}\": {msg}", entry.id));
                set_plugin_update_status(
                    plugin_model,
                    plugins,
                    &entry.id,
                    UpdateStatus::Failed,
                    msg,
                );
                return false;
            }
        }
    }

    let (write_result, lock_id): (Result<(), String>, &str) = match kind {
        PendingKind::Install => (
            install_write(&dir, &manifest.id, &raw_bytes),
            manifest.id.as_str(),
        ),
        PendingKind::Update => (update_write(&dir, &entry.id, &raw_bytes), entry.id.as_str()),
    };
    if let Err(e) = write_result {
        diag::line(format!(
            "{kind:?} \"{}\": could not write manifest: {e}",
            entry.id
        ));
        // `install_write`/`update_write` fold an `io::Error` in with
        // `.to_string()` — no more this app's own text than a validator's
        // refusal is, and `fail_pending_row` is the same sanitiser for both.
        return fail_pending_row(kind, &entry.id, plugins, plugin_model, registry_model, &e);
    }

    lock.set(
        lock_id,
        registry::RegistryLockEntry {
            origin_registry_url: base_url,
            origin_version: entry.version.clone(),
            origin_sha256: sha_hex,
            installed_at: now_unix(),
        },
    );
    // The one part of this operation that can still fail after the manifest
    // itself has already landed on disk. Left as a log line rather than
    // surfaced to the user: `handle_install_outcome` runs on the UI thread
    // inside the fast timer's drain loop, and `show_alert` blocks on a native
    // dialog on every platform this ships for — turning a rare bookkeeping
    // miss into a frozen app is a worse outcome than the one it would be
    // reporting. Nor is there a row-status code for "succeeded, but": 2 means
    // failed and draws a Retry button, which would ask the user to redo an
    // install that already worked. The consequence is real and named here
    // for whoever reads the log: without this entry, the next "Check
    // updates" has no `origin_sha256` to compare `entry.id`'s file against,
    // and reads the very manifest it just verified as an unexplained local
    // edit.
    if let Err(e) = registry::save_lockfile(&lock_path, &lock) {
        diag::line(format!(
            "{kind:?} \"{}\": could not save registry lockfile {} — a later \
             \"Check updates\" may misread this install as locally edited: {e}",
            entry.id,
            lock_path.display()
        ));
    }

    if kind == PendingKind::Install {
        remove_registry_new_row(registry_model, &entry.id);
    }
    true
}

/// Every `allowed_hosts` entry declared by any of `m`'s surfaces, in
/// first-seen order, case-insensitively de-duplicated — mirrors
/// `registry::analyze_trust`'s own `dest_hosts` de-dup idiom, over the
/// manifest's declared guard-rail rather than its actual request URLs, for
/// the trust dialog's "Allowed hosts" line.
fn all_allowed_hosts(m: &PluginManifest) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for s in &m.surface {
        for h in &s.allowed_hosts {
            push_host(&mut hosts, h);
        }
    }
    hosts
}

/// A `[[surface.auth]].type` value in its manifest-schema kebab-case
/// spelling — mirrors [`engine_label`] for the other half of the trust
/// dialog's disclosure text.
fn auth_type_label(kind: manifest::AuthType) -> &'static str {
    match kind {
        manifest::AuthType::CredentialsFile => "credentials-file",
        manifest::AuthType::Keychain => "keychain",
        manifest::AuthType::Env => "env",
        manifest::AuthType::ElectronSafeStorage => "electron-safe-storage",
        manifest::AuthType::WinCredential => "win-credential",
        manifest::AuthType::CredentialsMap => "credentials-map",
        manifest::AuthType::RejectWhen => "reject-when",
        manifest::AuthType::OauthRefresh => "oauth-refresh",
    }
}

/// `["a", "b", "c"]` as `"a, b and c"` — a list a person reads, not one a
/// program prints. No comma before the final "and", for two items same as
/// for more: `["a", "b"]` reads as `"a and b"`, never `"a, and b"`.
fn join_with_and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The most characters one manifest-supplied item may contribute to a trust
/// dialog line or a plugin-manager row before [`sanitize_trust_item`] cuts it
/// short with `…` — a dialog line or a row is meant to be read, not grown to
/// whatever length a hostile manifest cares to spell out. Counted in `char`s,
/// not bytes, so the cut point never lands inside a multi-byte character.
const TRUST_ITEM_MAX_CHARS: usize = 120;

/// Sanitise one manifest-supplied string before it reaches a trust dialog or
/// a plugin-manager row on either platform. [`applescript_escape`] only keeps
/// a string from breaking out of the AppleScript literal it's interpolated
/// into — it runs on macOS alone, and it has no opinion on a character that
/// quotes fine but still rewrites how the line *looks*. This is that
/// opinion, shared by both platforms:
/// * C0 controls and DEL (`applescript_escape` already turns these into a
///   space for its own reason; the Windows `MessageBoxW` arm never calls
///   that function at all, so without this they'd reach it raw);
/// * [`is_invisible_or_directional`] — the same class `sanitize_provider_text`
///   strips from a provider's own response, shared rather than reimplemented
///   here: a bidi override (U+202A–U+202E) can make a dialog *display* a
///   string in an order its bytes don't have, and a zero-width character
///   (U+200B–U+200D, U+FEFF, a tag character, …) makes two different
///   disclosures render identically — a manifest string reaching this
///   dialog is trusted for content, never for shape, and a smaller,
///   hand-picked class here than the one the rest of the app already
///   maintains would leave exactly that gap open.
///
/// Every one of those is turned into a space, then every run of whitespace
/// (including the ones this just produced) collapses to a single space and
/// the ends are trimmed, and the result is capped at
/// [`TRUST_ITEM_MAX_CHARS`] characters plus `…`. Done in one pass over `s`
/// rather than a filter-then-`split_whitespace`-then-`join`: the collapsing
/// is tracked with a `last_was_space` flag as the characters are read, so
/// there is no intermediate `String` for the stripped-but-uncollapsed text
/// and no `Vec<&str>` of words materialised only to be rejoined.
///
/// Applied to every manifest-supplied item [`build_trust_message`] renders —
/// the ping command line, each `local_files`/`credential_sources` entry,
/// each host, and the plugin id itself — never to the assembled `short`/
/// `detailed` strings afterwards: those are deliberately `\n`-separated
/// labelled lines, and collapsing whitespace across the whole message would
/// destroy that layout along with whatever it was sanitising. `handle_install_outcome`
/// applies it a second way: a validator refusal quotes the manifest's own
/// offending text, at whatever length that text happens to be, before the
/// row that shows it caps its own width — a sentence, where every other call
/// site sanitises a single short item, which is why this reaches for the
/// longer cap rather than [`tickover::plugin::sanitize_provider_text`]'s
/// label-sized one.
fn sanitize_trust_item(s: &str) -> String {
    let mut collapsed = String::with_capacity(s.len());
    // Starts `true` so a leading run of whitespace never gets a space of its
    // own pushed ahead of the first real character — the same effect
    // `split_whitespace` gave for free, kept without its intermediate `Vec`.
    let mut last_was_space = true;
    for ch in s.chars() {
        let strip = matches!(ch, '\u{0}'..='\u{1F}' | '\u{7F}') || is_invisible_or_directional(ch);
        let out = if strip { ' ' } else { ch };
        if out.is_whitespace() {
            last_was_space = true;
        } else {
            if last_was_space && !collapsed.is_empty() {
                collapsed.push(' ');
            }
            collapsed.push(out);
            last_was_space = false;
        }
    }
    if collapsed.chars().count() <= TRUST_ITEM_MAX_CHARS {
        collapsed
    } else {
        let truncated: String = collapsed.chars().take(TRUST_ITEM_MAX_CHARS).collect();
        format!("{truncated}…")
    }
}

/// The trust-dialog copy for a manifest whose `analyze_trust` disclosure
/// requires approval: a short first-pass warning and a fuller second-pass
/// breakdown (id, engine, the ordered auth chain, every destination host
/// with untrusted ones flagged, the manifest's own declared `allowed_hosts`,
/// and the fixed `redirects(0)` guarantee — see `registry::fetch_bytes`'s own
/// docs (the function this trust dialog gates a manifest download through)
/// for why that's always zero). Pure, so the wording is testable
/// without any dialog on screen at all — see [`show_trust_dialog`]. Every
/// manifest-supplied string that lands in either returned string has gone
/// through [`sanitize_trust_item`] first — see that function's own doc for
/// why a dialog needs more than `applescript_escape`'s quoting.
fn build_trust_message(
    id: &str,
    disclosure: &TrustDisclosure,
    allowed_hosts: &[String],
) -> (String, String) {
    let id = sanitize_trust_item(id);
    let auth_chain = disclosure
        .auth_types
        .iter()
        .map(|t| auth_type_label(*t))
        .collect::<Vec<_>>()
        .join(" → ");
    let engine = engine_label(disclosure.engine);
    let ping = disclosure.ping.as_deref().map(sanitize_trust_item);
    let local_files: Vec<String> = disclosure
        .local_files
        .iter()
        .map(|f| sanitize_trust_item(f))
        .collect();
    let credential_sources: Vec<String> = disclosure
        .credential_sources
        .iter()
        .map(|c| sanitize_trust_item(c))
        .collect();

    // The first pass is a screen somebody can approve from without opening
    // the second, so it names *every* thing this manifest does that is worth
    // stopping for — strongest first, because a command that runs is worse
    // news than a file that is read. The credential-chain and
    // credential-source clauses sit next to each other on purpose, even
    // though the source names a specific variable/service and so is
    // stronger news than a bare file path: they're one thought (what reads
    // a credential, then specifically what it reads), not two independent
    // severities to rank against `local_files`.
    let mut does: Vec<String> = Vec::new();
    if let Some(cmd) = &ping {
        does.push(format!(
            "runs a command after a quota window resets ({cmd})"
        ));
    }
    if !local_files.is_empty() {
        does.push(format!("reads local files ({})", local_files.join(", ")));
    }
    if !disclosure.auth_types.is_empty() {
        does.push(format!("reads a stored credential ({auth_chain})"));
    }
    if !credential_sources.is_empty() {
        // The gap this closes: the clause above already names the auth
        // chain's step *kinds* ("env"), which is exactly the disclosure a
        // registry manifest reading `AWS_SECRET_ACCESS_KEY` used to hide
        // behind. This names what each store-backed-by-something-other-
        // than-a-file step actually reads.
        does.push(format!(
            "reads a credential from {}",
            credential_sources.join(", ")
        ));
    }
    if !disclosure.untrusted_hosts.is_empty() {
        let untrusted: Vec<String> = disclosure
            .untrusted_hosts
            .iter()
            .map(|h| sanitize_trust_item(h))
            .collect();
        does.push(format!("sends to {}", untrusted.join(", ")));
    }
    if does.is_empty() {
        does.push(format!("runs on the {engine} engine"));
    }
    let short = format!(
        "\"{id}\" {}. Review before installing.",
        join_with_and(&does)
    );

    let dest_hosts = if disclosure.dest_hosts.is_empty() {
        "(none declared)".to_string()
    } else {
        disclosure
            .dest_hosts
            .iter()
            .map(|h| {
                let display = sanitize_trust_item(h);
                if disclosure
                    .untrusted_hosts
                    .iter()
                    .any(|u| u.eq_ignore_ascii_case(h))
                {
                    format!("{display} (untrusted)")
                } else {
                    display
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let allowed = if allowed_hosts.is_empty() {
        "(none declared)".to_string()
    } else {
        allowed_hosts
            .iter()
            .map(|h| sanitize_trust_item(h))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let local_files_line = if local_files.is_empty() {
        "(none)".to_string()
    } else {
        local_files.join(", ")
    };
    let credential_sources_line = if credential_sources.is_empty() {
        "(none)".to_string()
    } else {
        credential_sources.join(", ")
    };
    let runs = ping.clone().unwrap_or_else(|| "(nothing)".to_string());

    let detailed = format!(
        "Plugin id: {id}\nEngine: {engine}\nAuth chain: {auth_chain}\nReads credentials from: \
         {credential_sources_line}\nDestination hosts: {dest_hosts}\nAllowed hosts: {allowed}\n\
         Reads local files: {local_files_line}\nRuns after a reset: {runs}\n\
         Redirects: 0 (blocked)"
    );

    (short, detailed)
}

/// Native trust confirmation before writing a registry-sourced manifest to
/// disk — only shown when [`TrustDisclosure::requires_approval`] is true.
///
/// macOS runs it in two passes: [`build_trust_message`]'s short warning with
/// Cancel / Show Details / Install Anyway (default Cancel), and, if details
/// were asked for, the full breakdown with Cancel / Install Anyway. Windows
/// runs one pass carrying the full breakdown — see the arm itself for why.
///
/// Fails closed like `confirm_remove_plugin` on either: a dialog that could
/// not be shown, or one that was closed, is "not approved", never
/// "approved".
fn show_trust_dialog(id: &str, disclosure: &TrustDisclosure, allowed_hosts: &[String]) -> bool {
    let (short, detailed) = build_trust_message(id, disclosure, allowed_hosts);
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            r#"display dialog "{}" buttons {{"Cancel","Show Details","Install Anyway"}} default button "Cancel" cancel button "Cancel" with icon caution"#,
            applescript_escape(&short)
        );
        match run_osascript_dialog(&script).as_deref() {
            Some("Install Anyway") => true,
            Some("Show Details") => {
                let script2 = format!(
                    r#"display dialog "{}" buttons {{"Cancel","Install Anyway"}} default button "Cancel" cancel button "Cancel" with icon caution"#,
                    applescript_escape(&detailed)
                );
                run_osascript_dialog(&script2).as_deref() == Some("Install Anyway")
            }
            _ => false, // Cancel, closed, or osascript missing/failed
        }
    }
    #[cfg(target_os = "windows")]
    {
        // One pass, carrying the full breakdown. A message box's buttons are
        // the ones Windows supplies, so "Show Details" cannot be one of them
        // — and it does not need to be: that button exists only so the whole
        // disclosure isn't dumped on someone who never asked for it, and a
        // message box holds it comfortably. Showing `detailed` rather than
        // `short` is the safer direction to err in for a dialog whose whole
        // job is to state what is about to be trusted.
        let _ = &short;
        use windows::Win32::UI::WindowsAndMessaging::{
            IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
        };
        windows_message_box(
            "Install plugin?",
            &detailed,
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        ) == Some(IDYES)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (short, detailed);
        false
    }
}

/// Run one native `display dialog` and return the clicked button's text
/// (`None` on Cancel, a closed window, or osascript itself failing to
/// launch) — the multi-button generalization of `confirm_remove_plugin`'s
/// single-expected-button check.
#[cfg(target_os = "macos")]
fn run_osascript_dialog(script: &str) -> Option<String> {
    let out = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .output()
        .ok()?;
    if !out.status.success() {
        return None; // Cancel/window closed surfaces as a non-zero exit
    }
    parse_button_returned(&String::from_utf8_lossy(&out.stdout))
}

/// Pure parse of `display dialog`'s stdout, generalizing [`confirm_parse`]
/// beyond a single expected button: returns whatever text followed `"button
/// returned:"`, up to the next comma (the AppleEvent record may carry other
/// fields — see `confirm_parse`'s own doc comment on the same shape).
#[cfg(any(target_os = "macos", test))]
fn parse_button_returned(stdout: &str) -> Option<String> {
    let marker = "button returned:";
    let start = stdout.find(marker)? + marker.len();
    let rest = &stdout[start..];
    let end = rest.find(',').unwrap_or(rest.len());
    let text = rest[..end].trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

#[cfg(test)]
mod dock_panel_tests {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    use super::{
        activation_owned_by_tray, click_absorbed_by_its_activation as absorbed,
        dock_activation_edge, panel_target_visibility as target, popover_moves as moves, Shown,
        TRAY_CLICK_OWNS_ACTIVATION,
    };

    // Nothing happened this tick: whatever is on screen stays.
    #[test]
    fn idle_ticks_change_nothing() {
        assert!(target(false, 0, true));
        assert!(!target(false, 0, false));
    }

    // App already frontmost, so a Dock click is the only thing that click can
    // mean: toggle, exactly like the tray item does.
    #[test]
    fn click_on_frontmost_app_toggles() {
        assert!(!target(false, 1, true), "visible + click -> dismissed");
        assert!(target(false, 1, false), "hidden + click -> restored");
    }

    // Cmd-Tab sends no reopen event at all; without this the app comes forward
    // with nothing on screen and no way back.
    #[test]
    fn activation_alone_restores_a_hidden_panel() {
        assert!(target(true, 0, false));
        assert!(target(true, 0, true), "already visible -> left alone");
    }

    // Clicking a background app's Dock icon means "show me", never "dismiss".
    #[test]
    fn activating_click_never_dismisses() {
        assert!(target(true, 1, true), "visible -> stays up, just raised");
        assert!(target(true, 1, false), "hidden -> restored");
    }

    // Clicks can batch inside one poll interval. The activating click is
    // consumed; the rest toggle, so the count's parity decides.
    #[test]
    fn batched_clicks_resolve_by_parity() {
        assert!(!target(true, 2, true), "raise, then dismiss");
        assert!(!target(true, 2, false), "restore, then dismiss");
        assert!(target(true, 3, false), "restore, dismiss, restore");
        assert!(target(false, 2, true), "two toggles cancel out");
        assert!(!target(false, 3, true), "odd count still toggles");
    }

    // Both icons on screen at once: clicking the status item also activates
    // the app, and the dock-mode restore watches exactly that edge. Without
    // this, one click would be counted twice and the panel would toggle
    // straight back — which is why the two used to be mutually exclusive.
    #[test]
    fn a_status_item_click_owns_the_activation_it_causes() {
        let click = Instant::now();
        assert!(activation_owned_by_tray(Some(click), click));
        assert!(activation_owned_by_tray(
            Some(click),
            click + TRAY_CLICK_OWNS_ACTIVATION - Duration::from_millis(1)
        ));
        assert!(
            !activation_owned_by_tray(Some(click), click + TRAY_CLICK_OWNS_ACTIVATION),
            "a Dock click a moment later is still a Dock click"
        );
        assert!(
            !activation_owned_by_tray(None, click),
            "no click, nothing to own it"
        );
    }

    // Before this, `&&` short-circuited past the cell update whenever `active`
    // was `false`, so a fall back to inactive was invisible to it: the cell
    // stayed `true` from the app's own launch (`app_is_active()` is usually
    // `true` there) for the rest of the run, and every later rising edge read
    // `was == true` and reported no edge at all.
    #[test]
    fn dock_activation_edge_tracks_a_fall_back_to_inactive() {
        let cell = Cell::new(true); // started frontmost, like `app_is_active()` usually does
        assert!(
            !dock_activation_edge(&cell, true, false),
            "already active at the first tick — no edge yet"
        );
        assert!(
            !dock_activation_edge(&cell, false, false),
            "falling inactive is not itself an edge"
        );
        assert!(
            dock_activation_edge(&cell, true, false),
            "and becoming active again after that fall now reads as one"
        );
        assert!(
            !dock_activation_edge(&cell, true, false),
            "staying active on the next tick is not a second edge"
        );
    }

    #[test]
    fn dock_activation_edge_defers_to_the_tray() {
        let cell = Cell::new(false);
        assert!(
            !dock_activation_edge(&cell, true, true),
            "the tray already handled this activation"
        );
    }

    // A status-item click activates the app, and the reopen tick can see
    // that activation before the click's own event reaches the drain —
    // activation posts at press time, the event on release. The edge opens
    // the panel and marks `opened_by_activation_at`; the late-arriving click
    // is then the same gesture's other half and must be absorbed, not
    // toggled — otherwise the panel flicks open and straight back off and
    // the item only ever opens on the *second* click (the macOS bug this
    // fixes).
    #[test]
    fn a_click_landing_after_its_own_activation_open_is_absorbed() {
        use super::PRESS_DRAIN_SLACK;
        let opened = Instant::now();
        let press = opened + Duration::from_millis(80);
        // The plain window answers for most gestures.
        assert!(
            absorbed(Some(opened), Some(press), press + Duration::from_millis(10)),
            "the release lands right after the press's activation"
        );
        assert!(
            absorbed(
                Some(opened),
                None,
                opened + TRAY_CLICK_OWNS_ACTIVATION - Duration::from_millis(1)
            ),
            "no Down seen — still inside the gesture window"
        );
        assert!(
            !absorbed(Some(opened), None, opened + TRAY_CLICK_OWNS_ACTIVATION),
            "past it the click is a new intent"
        );
        assert!(
            !absorbed(None, Some(press), press),
            "a panel nobody activated open has nothing to absorb"
        );
        // The causal arm is what survives a held press: the release can land
        // seconds past the window and the mark is still its own gesture's.
        assert!(
            absorbed(Some(opened), Some(press), press + Duration::from_secs(2)),
            "a held press still absorbs its own release — duration is not the test"
        );
        // Its boundary, past the window: the mark must sit within drain
        // latency of this gesture's press — the drain can be stretched by
        // the winning tick's own open work, which is why the slack is a
        // latency bound and not a gesture one.
        let old_mark = opened;
        assert!(
            absorbed(
                Some(old_mark),
                Some(old_mark + PRESS_DRAIN_SLACK),
                old_mark + Duration::from_secs(2)
            ),
            "a mark exactly a slack before the press still counts"
        );
        assert!(
            !absorbed(
                Some(old_mark),
                Some(old_mark + PRESS_DRAIN_SLACK + Duration::from_millis(1)),
                old_mark + Duration::from_secs(2)
            ),
            "one millisecond past it does not — that mark is another gesture's"
        );
        assert!(
            !absorbed(
                Some(old_mark),
                Some(old_mark + Duration::from_secs(1)),
                old_mark + Duration::from_secs(1) + Duration::from_millis(50)
            ),
            "a press a whole second after the mark is plainly a new intent"
        );
        // And the direction matters, not just the distance: a mark stamped
        // *after* this gesture's `Down` drained can never be its activation
        // — the `Down` would have suppressed that edge first. An unrelated
        // activation during a hold must not pair however close it sits.
        assert!(
            !absorbed(
                Some(press + Duration::from_millis(50)),
                Some(press),
                press + Duration::from_secs(2)
            ),
            "a mark raised mid-hold by something else is not the gesture's"
        );
    }

    // The mark is what makes the two orderings equal: click-first is owned
    // via `tray_click_at`, edge-first via `opened_by_activation_at` —
    // whichever half arrives second finds the other has already answered.
    #[test]
    fn both_orderings_of_one_gesture_open_exactly_once() {
        // Edge first: activation opens (marked), the drained click absorbs.
        let opened_at = Instant::now();
        let press = opened_at + Duration::from_millis(50);
        assert!(target(true, 0, false), "the edge opens");
        assert!(
            absorbed(
                Some(opened_at),
                Some(press),
                press + Duration::from_millis(40)
            ),
            "and its click does not toggle the result"
        );
        // Click first: the drain opens, the edge is suppressed by
        // `by_tray` — asserted already in `dock_activation_edge_defers_to_the_tray`.
    }

    // The flyout hangs off the status item, so every show places it. Nothing
    // about it is the user's to arrange, and a stale position would leave it
    // pointing at an icon it is no longer under.
    #[test]
    fn a_flyout_is_placed_every_time_it_is_shown() {
        for shown in [Shown::ByTrayClick, Shown::ByAnythingElse] {
            assert!(moves(false, false, shown), "first show");
            assert!(moves(false, true, shown), "and every one after it");
        }
    }

    // In dock mode the window is the user's to put somewhere, so it is placed
    // once — a window that has never been placed has no position worth
    // keeping — and left alone from then on.
    #[test]
    fn a_dock_window_is_placed_once_and_then_left_where_it_was_put() {
        assert!(
            moves(true, false, Shown::ByAnythingElse),
            "it has to start somewhere"
        );
        assert!(
            !moves(true, true, Shown::ByAnythingElse),
            "a Dock reopen restores the panel, it does not rearrange it"
        );
    }

    // The exception, and the reason this decision exists: clicking the status
    // item points at a spot on screen. Dock mode does not make that click mean
    // anything else, so the panel goes under the icon that was clicked even
    // though the same window can be dragged anywhere the rest of the time.
    #[test]
    fn a_tray_click_moves_the_panel_under_its_icon_even_in_dock_mode() {
        assert!(moves(true, true, Shown::ByTrayClick));
    }

    #[test]
    fn a_click_that_closed_the_panel_does_not_also_reopen_it() {
        use super::{tray_click_dismissed_panel as dismissed, TRAY_CLICK_DISMISS_WINDOW};
        let hidden = Instant::now();
        assert!(
            dismissed(Some(hidden), None, hidden + Duration::from_millis(10)),
            "the click arrives just after the hide it caused"
        );
        assert!(
            !dismissed(Some(hidden), None, hidden + TRAY_CLICK_DISMISS_WINDOW),
            "long enough later and it is a fresh request to open"
        );
        assert!(
            !dismissed(None, None, hidden),
            "a panel that was never hidden by focus loss cannot have been dismissed"
        );
    }

    #[test]
    fn a_held_press_still_dismisses_no_matter_how_long_the_hold() {
        use super::tray_click_dismissed_panel as dismissed;
        // The gesture's own timeline: the hide is stamped at real press time,
        // the `Down` mark when the event drains — later, so the mark reads
        // slightly *after* the hide it pairs with.
        let hidden = Instant::now();
        let press = hidden + Duration::from_millis(60);
        // However long the button is held, the release completes the same
        // gesture: the panel it closed stays closed. Short holds are covered
        // by the window; past it the causal arm is the only thing that can.
        for hold in [100u64, 600, 2_500] {
            let up = press + Duration::from_millis(hold);
            assert!(
                dismissed(Some(hidden), Some(press), up),
                "a {hold}ms hold is still the press's own dismissal"
            );
        }
        // A hide that fails both arms — outside the release window *and*
        // beyond drain latency of the press — is a different cause: the user
        // clicked away, waited, and this click is an ordinary open.
        let press = hidden + Duration::from_millis(900);
        let up = press + Duration::from_millis(280);
        let long_ago = hidden + Duration::from_millis(400);
        assert!(
            !dismissed(Some(long_ago), Some(press), up),
            "a hide half a second before the press is a new intent"
        );
    }

    #[test]
    fn the_dismissal_follows_the_press_not_the_release() {
        use super::{tray_click_dismissed_panel as dismissed, PRESS_DRAIN_SLACK};
        // The failure the press-based answer fixes: panel open, user presses,
        // focus loss hides the panel at press time, the button is held past
        // the old 500ms window, and release used to read "closed, so open" —
        // reopening the panel the gesture just dismissed.
        let t0 = Instant::now();
        // The hide sits at real press time; the `Down` mark lags it by the
        // drain — well inside the slack — and the release is a 900ms hold,
        // long past the window: only the causal arm can still say dismissed.
        let hidden = t0 + Duration::from_millis(500);
        let press = hidden + Duration::from_millis(60);
        let up = press + Duration::from_millis(900);
        assert!(dismissed(Some(hidden), Some(press), up));
        // Boundary past the window: a hide exactly `PRESS_DRAIN_SLACK` before
        // the press still counts — the mark can lag the real press by the
        // winning tick's whole open pass — and one millisecond earlier does
        // not.
        let boundary = press - PRESS_DRAIN_SLACK;
        assert!(dismissed(Some(boundary), Some(press), up));
        assert!(!dismissed(
            Some(boundary - Duration::from_millis(1)),
            Some(press),
            up
        ));
    }

    // The pairing is symmetric because both marks and the `Down` mark are
    // drain-side timestamps of press-time events: either can lag the other.
    // What it must never do is reach past drain latency in *either*
    // direction — a mark created during a held press by something else is
    // not this gesture's.
    #[test]
    fn a_mark_pairs_with_its_press_within_drain_latency_either_way() {
        use super::{mark_pairs_with_press as pairs, PRESS_DRAIN_SLACK};
        let press = Instant::now();
        assert!(pairs(press, press), "same pass");
        assert!(
            pairs(press - PRESS_DRAIN_SLACK, press),
            "mark lagged the drain"
        );
        assert!(
            pairs(press + PRESS_DRAIN_SLACK, press),
            "drain lagged the mark"
        );
        assert!(
            !pairs(press - PRESS_DRAIN_SLACK - Duration::from_millis(1), press),
            "an older gesture's mark is out"
        );
        assert!(
            !pairs(press + PRESS_DRAIN_SLACK + Duration::from_millis(1), press),
            "and so is a mark something else raised mid-hold"
        );
    }

    #[test]
    fn only_the_platform_that_needs_the_suppression_applies_it() {
        use super::TRAY_CLICK_CAN_ARRIVE_AFTER_ITS_OWN_DISMISSAL as APPLIES;
        // The mark is armed by *any* focus loss — another app taking focus,
        // the desktop, the one at launch — so wherever this is on, a click
        // that follows an unrelated dismissal inside the window is swallowed.
        // That price is worth paying only where the click really can arrive
        // after the hide it caused, which is Windows.
        assert_eq!(APPLIES, cfg!(target_os = "windows"));
    }
}

#[cfg(test)]
mod popover_placement_tests {
    use super::{popover_origin, POPOVER_GAP, POPOVER_MARGIN};

    // A 2560×1440 screen at the origin, the machine this was first found on.
    const SCREEN: (f64, f64, f64, f64) = (0.0, 0.0, 2560.0, 1440.0);
    // The card as it is actually sized (see `AppWindow`'s own width).
    const CARD: (f64, f64) = (420.0, 339.0);

    #[test]
    fn a_card_with_nothing_to_hang_off_still_lands_on_the_screen() {
        // Dock mode's first placement and the snapshot path pass no anchor.
        // The offsets used there are an opening position, not a fit: on a
        // display smaller than the card they used to start it off the edge.
        let small = (0.0, 0.0, 320.0, 240.0);
        let (x, y) = popover_origin(None, CARD, small, 1.0);
        assert!(x >= POPOVER_MARGIN, "starts inside the left edge");
        assert!(y >= POPOVER_MARGIN, "and inside the top");
        // Wider than the screen: pinned to the margin rather than panicking on
        // an inverted clamp range.
        assert_eq!(x, POPOVER_MARGIN);
        // Roomy screen: the opening offsets are used as they were.
        let (x, y) = popover_origin(None, CARD, SCREEN, 1.0);
        assert_eq!((x, y), (240.0, 48.0));
    }

    #[test]
    fn a_menu_bar_item_at_the_top_still_hangs_its_card_underneath() {
        // macOS's arrangement, which must not change: the item is at the top
        // of the screen and there is room below it for the whole card.
        let item = (1200.0, 0.0, 24.0, 24.0);
        let (x, y) = popover_origin(Some(item), CARD, SCREEN, 1.0);
        assert_eq!(y, 24.0 + POPOVER_GAP);
        assert_eq!(x, 1200.0 + 12.0 - 210.0, "centred on the item");
    }

    #[test]
    fn a_taskbar_item_at_the_bottom_puts_the_card_above_it() {
        // The Windows default, and the placement that used to run off the
        // screen: a 339px card at y=1261 on a 1440px screen showed only its
        // first row.
        let item = (2260.0, 1215.0, 40.0, 40.0);
        let (_, y) = popover_origin(Some(item), CARD, SCREEN, 1.0);
        assert_eq!(y, 1215.0 - 339.0 - POPOVER_GAP);
        assert!(
            y + 339.0 <= 1215.0,
            "the card clears the taskbar it hangs off"
        );
        assert!(y >= 0.0, "and stays on the screen");
    }

    #[test]
    fn an_item_near_a_screen_edge_pulls_the_card_back_inside() {
        // The notification area sits at the right-hand end of the taskbar, so
        // a card centred on it would hang off the right edge by ~200px.
        let item = (2540.0, 1400.0, 20.0, 20.0);
        let (x, _) = popover_origin(Some(item), CARD, SCREEN, 1.0);
        assert_eq!(x, 2560.0 - 420.0 - POPOVER_MARGIN);
    }

    #[test]
    fn a_second_monitor_is_measured_from_its_own_origin_not_the_desktops() {
        // A screen to the left of the primary one: negative coordinates, where
        // clamping against a 0-based origin would shove the card onto the
        // wrong display.
        let screen = (-1920.0, 0.0, 1920.0, 1080.0);
        let item = (-40.0, 1040.0, 40.0, 40.0);
        let (x, y) = popover_origin(Some(item), CARD, screen, 1.0);
        assert_eq!(y, 1040.0 - 339.0 - POPOVER_GAP);
        assert_eq!(x, -1920.0 + 1920.0 - 420.0 - POPOVER_MARGIN);
        assert!(x >= -1920.0, "still on the monitor the item is on");
    }

    #[test]
    fn a_card_taller_than_the_screen_sits_at_the_top_rather_than_off_either_end() {
        // Neither side fits. The list scrolls; the card must still be on
        // screen for that to be reachable at all.
        let screen = (0.0, 0.0, 1024.0, 300.0);
        let item = (900.0, 260.0, 24.0, 24.0);
        let (_, y) = popover_origin(Some(item), CARD, screen, 1.0);
        assert_eq!(y, POPOVER_MARGIN);
    }

    #[test]
    fn a_card_wider_than_the_screen_is_placed_rather_than_panicking() {
        // `clamp` with an inverted range panics; the upper bound is held at or
        // above the lower one so this can only ever be a placement.
        let screen = (0.0, 0.0, 320.0, 1440.0);
        let item = (300.0, 1400.0, 20.0, 20.0);
        let (x, _) = popover_origin(Some(item), CARD, screen, 1.0);
        assert_eq!(x, POPOVER_MARGIN);
    }

    #[test]
    fn scaling_scales_the_gap_and_the_margin_with_everything_else() {
        let screen = (0.0, 0.0, 2560.0, 1440.0);
        let item = (1200.0, 0.0, 48.0, 48.0);
        let (_, y) = popover_origin(Some(item), CARD, screen, 2.0);
        assert_eq!(y, 48.0 + POPOVER_GAP * 2.0);
    }

    #[test]
    fn with_no_item_to_hang_off_the_card_lands_inside_the_screen_it_was_given() {
        let screen = (-1920.0, 0.0, 1920.0, 1080.0);
        let (x, y) = popover_origin(None, CARD, screen, 1.0);
        assert_eq!((x, y), (-1920.0 + 240.0, 48.0));
    }

    use super::{anchor_on_a_monitor, rect_contains, rects_overlap};

    // The status item reports `(0, screen_height)` for a moment after the
    // tray is created — its frame before the menu bar has laid it out. A
    // click drained in that window used to anchor the card to a point below
    // every monitor, and `popover_origin`'s "above" side then parked it at
    // the bottom-left of the screen.
    #[test]
    fn a_status_items_not_yet_laid_out_rect_is_not_an_anchor() {
        let mons = [SCREEN];
        // The transient rect macOS reported on the machine this was found on.
        let transient = (0.0, 1440.0, 149.0, 30.0);
        assert!(
            !anchor_on_a_monitor(transient, &mons),
            "below the screen's bottom edge — no monitor holds its centre"
        );
        // The same item once laid out: top of the screen, clearly inside.
        let laid_out = (745.0, 0.0, 149.0, 30.0);
        assert!(anchor_on_a_monitor(laid_out, &mons));
        // Containment is inclusive at the top and exclusive past the bottom
        // edge — a rect flush with the last row is still an anchor.
        let last_row = (0.0, 1410.0, 149.0, 30.0);
        assert!(anchor_on_a_monitor(last_row, &mons));
    }

    #[test]
    fn an_anchor_counts_on_any_monitor_not_just_the_main_one() {
        let left = (-1920.0, 0.0, 1920.0, 1080.0);
        let mons = [SCREEN, left];
        let item = (-40.0, 1040.0, 40.0, 40.0);
        assert!(anchor_on_a_monitor(item, &mons));
        assert!(!anchor_on_a_monitor(item, &[SCREEN]));
    }

    #[test]
    fn rect_contains_is_inclusive_at_the_origin_and_exclusive_past_the_edge() {
        assert!(rect_contains(SCREEN, (0.0, 0.0)));
        assert!(rect_contains(SCREEN, (2559.0, 1439.0)));
        assert!(!rect_contains(SCREEN, (2560.0, 0.0)));
        assert!(!rect_contains(SCREEN, (0.0, 1440.0)));
        assert!(!rect_contains(SCREEN, (-1.0, 700.0)));
    }

    #[test]
    fn rects_overlap_only_when_they_share_area() {
        let window = (240.0, 62.0, 420.0, 925.0);
        assert!(rects_overlap(SCREEN, window));
        // Parked entirely on the other monitor: no overlap with the main one.
        let left = (-1920.0, 0.0, 1920.0, 1080.0);
        assert!(!rects_overlap(left, window));
        // Touching an edge is not overlapping it.
        let flush_below = (0.0, 1440.0, 420.0, 100.0);
        assert!(!rects_overlap(SCREEN, flush_below));
        let flush_right = (2560.0, 0.0, 100.0, 100.0);
        assert!(!rects_overlap(SCREEN, flush_right));
        // A sliver across the boundary is still on the screen.
        let straddling = (2500.0, 700.0, 420.0, 100.0);
        assert!(rects_overlap(SCREEN, straddling));
    }
}

#[cfg(test)]
mod title_tests {
    use super::*;
    use tickover::model::Role;

    const NOW: u64 = 1_800_000_000;

    /// Guards every test that reads or mutates the real `PATH` environment
    /// variable — `cargo test`'s default threading runs test functions
    /// concurrently, and `std::env::set_var` is process-wide, so a test that
    /// temporarily replaces `PATH` and one that merely reads it (`find_bin`,
    /// `cli_path_env`) would otherwise race. Same convention `plugin::auth`
    /// already uses for its own `PATH`-mutating test.
    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Test-only uniform-gate resolver: every non-opt-in surface always, every
    /// opt-in one iff `opt_in_enabled`. Production's [`active_surface_ids`]
    /// reads each opt-in surface's state independently from `config`; this
    /// pins them all to one bool so the `readings_with` fixtures below stay
    /// pure (no on-disk config) — `active_surface_ids` itself is exercised
    /// directly, against real `config`, by
    /// `active_surface_ids_reads_the_opt_in_gate_from_config` further down.
    fn active_surface_ids_with(m: &PluginManifest, opt_in_enabled: bool) -> Vec<String> {
        m.surface
            .iter()
            .filter(|s| !s.opt_in || opt_in_enabled)
            .map(|s| s.id.clone())
            .collect()
    }

    fn win(label: &str, role: Role, used: f64, in_secs: u64, minutes: u64) -> Window {
        Window {
            // The key an engine would have built from `two_window_manifest`,
            // which is the manifest these fixtures stand in for: it declares no
            // window ids, so each entry falls back to its position. Left empty,
            // these rows would carry no identity and the reconciler could not
            // tell one from another — which is the thing under test elsewhere.
            key: match label {
                "5H" => "w0:".to_string(),
                "WK" => "w1:".to_string(),
                other => format!("{other}:"),
            },
            label: label.into(),
            role,
            used_percent: Some(used),
            resets_at: Some(NOW + in_secs),
            period_minutes: Some(minutes),
        }
    }

    fn empty_window(label: &str, role: Role) -> Window {
        Window {
            key: String::new(),
            label: label.into(),
            role,
            used_percent: None,
            resets_at: None,
            period_minutes: None,
        }
    }

    fn current_freshness() -> ReadingFreshness {
        ReadingFreshness::Current { sampled_at: NOW }
    }

    /// The Primary window's reset time, which is what the auto-ping selects a
    /// window by. A test-local helper now that `primary_window_of` hands back
    /// the whole window (the ping also needs its `used_percent`, and a window
    /// reported *without* a reset is a state it must still see).
    fn primary_reset(readings: &[ProviderReading], id: &str) -> Option<u64> {
        primary_window_of(readings, id)?.resets_at
    }

    #[test]
    fn window_title_names_the_length_and_falls_back_to_the_manifest_chip() {
        let titled = |minutes: Option<u64>| {
            window_title(&Window {
                key: String::new(),
                label: "WK".into(),
                role: Role::Secondary,
                used_percent: Some(1.0),
                resets_at: None,
                period_minutes: minutes,
            })
        };
        assert_eq!(titled(Some(10_080)), "Weekly limit");
        assert_eq!(titled(Some(1_440)), "Daily limit");
        assert_eq!(titled(Some(300)), "5-hour limit");
        assert_eq!(titled(Some(60)), "1-hour limit");
        assert_eq!(titled(Some(30)), "30-minute limit");
        // Lengths with no natural phrase, and windows that declare none at
        // all, keep the label the manifest chose.
        assert_eq!(
            titled(Some(90)),
            "WK limit",
            "an hour and a half has no name"
        );
        assert_eq!(titled(None), "WK limit");
        assert_eq!(
            titled(Some(0)),
            "WK limit",
            "a zero-length window names nothing"
        );
    }

    #[test]
    fn an_extra_window_keeps_its_own_label_even_at_a_weekly_length() {
        // A billing-period credit-spend figure at a week-long length is not
        // a rate limit — captioning it "Weekly limit" the way a Primary
        // window's own length would rename it into one, which is exactly
        // what `Role::Extra` exists to refuse.
        assert_eq!(
            window_title_of("Credits used", Role::Extra, Some(10_080)),
            "Credits used"
        );
        assert_eq!(window_title_of("WK", Role::Extra, Some(10_080)), "WK");
        assert_eq!(
            window_title_of("WK", Role::Primary, Some(10_080)),
            "Weekly limit",
            "a short chip on Primary/Secondary is captioned by the length"
        );
        // Descriptive Primary/Secondary labels stay verbatim so providers with
        // multiple groups can name which group a quota belongs to.
        assert_eq!(
            window_title_of("Gemini · 5-hour", Role::Primary, Some(300)),
            "Gemini · 5-hour"
        );
        assert_eq!(
            window_title_of("Gemini · Weekly", Role::Secondary, Some(10_080)),
            "Gemini · Weekly"
        );
    }

    #[test]
    fn a_primary_window_with_a_weekly_length_gets_a_dated_reset_clock() {
        // `window_title` already names this "Weekly limit" from its length
        // alone, independent of role — `window_data`'s own `weekly` flag
        // used to disagree, reading `role = "primary"` as "never dated"
        // regardless of length, so the caption and the clock underneath it
        // told two different stories.
        let w = win("5H", Role::Primary, 50.0, 3 * 86400, 10_080);
        let data = window_data(NOW, &w, 50.0, None);
        assert_eq!(data.label, "Weekly limit");
        assert!(
            data.reset_at.contains(' '),
            "a week-away reset needs a date, not just a time of day: {:?}",
            data.reset_at
        );
    }

    #[test]
    fn a_secondary_window_with_no_declared_length_still_gets_a_dated_reset_clock() {
        // The old role default, kept as the fallback for exactly the case a
        // date matters most for: a `Secondary` window that never states its
        // own length at all.
        let w = Window {
            key: "w1:".to_string(),
            label: "WK".into(),
            role: Role::Secondary,
            used_percent: Some(50.0),
            resets_at: Some(NOW + 3 * 86400),
            period_minutes: None,
        };
        let data = window_data(NOW, &w, 50.0, None);
        assert!(
            data.reset_at.contains(' '),
            "a Secondary window with no stated length must still fall back to a dated clock: {:?}",
            data.reset_at
        );
    }

    #[test]
    fn a_primary_window_with_a_short_length_still_gets_a_bare_time() {
        // The mirror case, so the fix above isn't just "always show a date":
        // a `Primary` window at its ordinary 5-hour length keeps the bare
        // time it always had.
        let w = win("5H", Role::Primary, 50.0, 3 * 3600, 300);
        let data = window_data(NOW, &w, 50.0, None);
        assert!(
            !data.reset_at.contains(' '),
            "a same-day reset needs no date: {:?}",
            data.reset_at
        );
    }

    #[test]
    fn unstarted_floating_window_renders_without_fake_countdown() {
        // 0% used with reset roughly a full period ahead (within 120s) is an
        // unstarted placeholder whose reset moves with the clock.
        for delta in [18_000, 18_000 - 60] {
            let w = win("Claude & GPT · 5-hour", Role::Extra, 0.0, delta, 300);
            let data = window_data(NOW, &w, 0.0, None);
            assert!(data.not_started, "delta {delta} must mark not_started");
            assert_eq!(data.reset_rel, "");
            assert_eq!(data.reset_at, "");
        }

        // Any spend > 0%, an already-ticking 0% window further from reset, or a
        // missing reset keeps the normal bar rendering.
        let active = win("Claude & GPT · 5-hour", Role::Extra, 0.017, 18_000 - 5, 300);
        assert!(!window_data(NOW, &active, 0.017, None).not_started);

        let ticking_zero = win("Claude & GPT · 5-hour", Role::Extra, 0.0, 18_000 - 600, 300);
        assert!(!window_data(NOW, &ticking_zero, 0.0, None).not_started);

        let no_reset = Window {
            key: "w0:".to_string(),
            label: "5H".into(),
            role: Role::Primary,
            used_percent: Some(0.0),
            resets_at: None,
            period_minutes: Some(300),
        };
        assert!(!window_data(NOW, &no_reset, 0.0, None).not_started);
    }

    /// Direct `ProviderReading` fixture, mirroring what a log-file-engine
    /// plugin (Codex) produces — see `plugin::engine_logfile`'s own tests for
    /// the classification that gets it there. `bare_when_sole: true` here
    /// mirrors what `readings()` (below) sets for the lowest-`order` plugin.
    fn codex_reading(windows: Vec<Window>) -> ProviderReading {
        ProviderReading {
            id: "codex".into(),
            name: "Codex".into(),
            short: "Cx".into(),
            tag: None,
            account: None,
            observation: None,
            windows,
            balances: Vec::new(),
            error: None,
            token_renewal: TokenRenewal::No,
            quota_status: None,
            in_menu_bar: true,
            bare_when_sole: true,
        }
    }

    /// Direct `ProviderReading` fixture for one Claude surface — mirrors what
    /// `engine_http` produces (`bare_when_sole` always false).
    fn claude_reading(
        id: &str,
        in_menu_bar: bool,
        windows: Vec<Window>,
        error: Option<&str>,
    ) -> ProviderReading {
        ProviderReading {
            id: id.into(),
            name: "Claude".into(),
            short: "Cl".into(),
            tag: None,
            account: None,
            observation: None,
            windows,
            balances: Vec::new(),
            error: error.map(str::to_string),
            token_renewal: TokenRenewal::No,
            quota_status: None,
            in_menu_bar,
            bare_when_sole: false,
        }
    }

    // ── credentials_just_lost ────────────────────────────────────────────

    #[test]
    fn a_surface_switched_off_leaves_nothing_behind_to_be_announced_later() {
        // The scenario this test pins: turn off an opt-in surface
        // while it is healthy, sign out of that tool, turn the surface back on.
        // With its reading still cached, the next fetch compares a healthy
        // reading against an empty chain and announces a row as having
        // disappeared — a row that left the panel when the toggle did, and was
        // not on screen "a moment ago" at all.
        //
        // Disabling a whole *plugin* already drops its readings
        // (`on_plugin_enabled_changed`); a surface is the same fact one level
        // down, so it drops its own.
        let cache: PluginCache = Rc::new(RefCell::new(HashMap::new()));
        cache.borrow_mut().insert(
            "claude".to_string(),
            vec![
                claude_reading("claude-cli", true, codex_windows(), None),
                claude_reading("claude-desktop", false, codex_windows(), None),
                // A log-file engine's sub-account row, filed under the surface
                // it came from — `surface_id_active` treats it as part of that
                // surface, so forgetting the surface has to forget this too.
                claude_reading("claude-desktop#work", false, codex_windows(), None),
            ],
        );

        drop_surface_reading(&cache, "claude", "desktop");

        let left: Vec<String> = cache.borrow()["claude"]
            .iter()
            .map(|r| r.id.clone())
            .collect();
        assert_eq!(
            left,
            vec!["claude-cli".to_string()],
            "only the other surface survives"
        );

        // The lone synthesized surface is filed under the bare plugin id, and
        // the same call has to find it there.
        cache.borrow_mut().insert(
            "grok".to_string(),
            vec![claude_reading("grok", true, codex_windows(), None)],
        );
        drop_surface_reading(&cache, "grok", "default");
        assert!(
            cache.borrow()["grok"].is_empty(),
            "a default surface is the plugin id itself"
        );
    }

    #[test]
    fn a_row_that_disappears_says_so_once_and_only_if_it_was_on_screen() {
        let with_token = |id: &str| claude_reading(id, true, codex_windows(), None);
        let empty = |id: &str| claude_reading(id, true, Vec::new(), Some(auth::NO_CREDENTIALS));
        let names = |v: Vec<&ProviderReading>| -> Vec<String> {
            v.into_iter().map(|r| r.id.clone()).collect()
        };

        // The case this exists for: drawn a moment ago, hidden now.
        assert_eq!(
            names(credentials_just_lost(
                &[with_token("claude-cli")],
                &[empty("claude-cli")]
            )),
            vec!["claude-cli".to_string()]
        );

        // A provider nobody ever signed into. Five manifests ship and most
        // machines have one or two of the tools; this is why installing the
        // app does not write four lines about the others.
        assert!(credentials_just_lost(&[], &[empty("grok")]).is_empty());

        // The poll after the transition. Without this the same sentence lands
        // every refresh_secs, forever, and the log stops being readable.
        assert!(credentials_just_lost(&[empty("grok")], &[empty("grok")]).is_empty());

        // Some other failure is already on the row, where the user can see it.
        // Only the vanishing state is unexplained, so only it speaks here.
        let http_500 = |id: &str| claude_reading(id, true, Vec::new(), Some("HTTP 500"));
        assert!(
            credentials_just_lost(&[with_token("claude-cli")], &[http_500("claude-cli")])
                .is_empty()
        );

        // The other side of that: a row that was showing an error and is hidden
        // now has still disappeared, and "where did it go?" is the same
        // question. The predicate is "was drawn", not "was healthy" — a version
        // demanding a previous success would go quiet exactly when a provider
        // fails its way out of the panel.
        assert_eq!(
            names(credentials_just_lost(&[http_500("grok")], &[empty("grok")])),
            vec!["grok".to_string()]
        );

        // A recovery is visible on the panel itself — the row comes back — so
        // it needs no line of its own.
        assert!(
            credentials_just_lost(&[empty("claude-cli")], &[with_token("claude-cli")]).is_empty()
        );

        // Per surface, not per plugin: one Claude login can lapse while the
        // other keeps working, and the line has to name which.
        assert_eq!(
            names(credentials_just_lost(
                &[with_token("claude-cli"), with_token("claude-desktop")],
                &[empty("claude-cli"), with_token("claude-desktop")],
            )),
            vec!["claude-cli".to_string()]
        );
    }

    fn codex_windows() -> Vec<Window> {
        vec![
            win("5H", Role::Primary, 4.0, 3720, 300), // 4% used · 1h2m
            win("WK", Role::Secondary, 20.0, 3 * 86400 + 4 * 3600, 10080), // 20% used · 3d4h
        ]
    }

    fn claude_windows() -> Vec<Window> {
        vec![
            win("5H", Role::Primary, 45.4, 7800, 300), // 45% used · 2h10m
            win("WK", Role::Secondary, 70.0, 2 * 86400 + 16 * 3600, 10080), // 70% used · 2d16h
        ]
    }

    #[test]
    fn codex_only_keeps_bare_form() {
        let title = menu_bar_title(&[codex_reading(codex_windows())]);
        assert_eq!(title, "04/20");
    }

    #[test]
    fn both_providers_get_prefixes() {
        let title = menu_bar_title(&[
            codex_reading(codex_windows()),
            claude_reading("claude-cli", true, claude_windows(), None),
        ]);
        assert_eq!(title, "Cx 04/20 · Cl 45/70");
    }

    #[test]
    fn claude_only_when_codex_absent() {
        let title = menu_bar_title(&[claude_reading("claude-cli", true, claude_windows(), None)]);
        assert_eq!(title, "Cl 45/70");
    }

    #[test]
    fn errored_or_desktop_claude_readings_are_ignored() {
        let title = menu_bar_title(&[
            codex_reading(codex_windows()),
            claude_reading("claude-cli", true, Vec::new(), Some("token expired")),
        ]);
        assert_eq!(title, "04/20");

        let desktop = claude_reading("claude-desktop", false, claude_windows(), None);
        let title = menu_bar_title(&[desktop]);
        assert_eq!(title, "Tickover", "menu bar tracks the CLI account only");
    }

    #[test]
    fn no_data_falls_back_to_app_name() {
        assert_eq!(menu_bar_title(&[]), "Tickover");
    }

    #[test]
    fn a_reset_far_in_the_past_projects_forward_without_counting_to_it() {
        // The provider supplies both numbers. A stale timestamp beside a short
        // window used to be a loop of tens of millions of iterations, run once
        // a second per window, on the thread that draws the panel.
        // The grid is `target + k*period`, so the answer is the first point on
        // that grid strictly after `now` — 100, 160, … 1000, 1060.
        assert_eq!(
            next_reset_after(100, 1_000, 60),
            1_060,
            "first reset strictly after now"
        );
        assert_eq!(
            next_reset_after(1_000, 1_000, 60),
            1_060,
            "a reset landing exactly on now moves on"
        );
        assert_eq!(
            next_reset_after(2_000, 1_000, 60),
            2_000,
            "a future reset is left alone"
        );
        assert_eq!(
            next_reset_after(1, 1_787_000_000, 60) % 60,
            1,
            "phase is preserved"
        );
        assert!(next_reset_after(1, 1_787_000_000, 60) > 1_787_000_000);
        assert_eq!(
            next_reset_after(1, 1_000, 0),
            1,
            "a zero period never comes round"
        );
        assert_eq!(
            next_reset_after(1, u64::MAX - 1, u64::MAX),
            u64::MAX,
            "a period that overflows saturates instead of wrapping"
        );
    }

    /// `menu_bar_title` renders from `used_percent` alone — `resets_at` never
    /// enters into it — so a Primary window whose reset has already lapsed
    /// still prints its (zero-padded) usage figure exactly like a live one;
    /// only the weekly slot, unreported here, falls back to the placeholder.
    /// Named for what this actually checks, not for the reset-projection
    /// arithmetic the fixture's own comment used to imply it exercised —
    /// `next_reset_after` (see the test above) is what that belongs to.
    #[test]
    fn menu_bar_title_ignores_a_lapsed_reset_and_placeholders_the_missing_weekly() {
        let windows = vec![
            Window {
                key: String::new(),
                label: "5H".into(),
                role: Role::Primary,
                used_percent: Some(0.0),
                resets_at: Some(NOW - 100),
                period_minutes: Some(300),
            },
            empty_window("WK", Role::Secondary),
        ];
        let title = menu_bar_title(&[codex_reading(windows)]);
        assert_eq!(title, "00/--", "missing weekly renders as a placeholder");
    }

    /// A log-file provider that doesn't fix slot order can report the weekly
    /// window alone (see `plugin::engine_logfile`'s own classification
    /// tests, which cover getting from the raw log line to this shape); this
    /// test only checks what `menu_bar_title`/`primary_reset` do with an
    /// already-classified "weekly only" reading — Primary empty, Secondary
    /// populated.
    #[test]
    fn weekly_only_reading_leaves_the_primary_slot_empty() {
        let windows = vec![
            empty_window("5H", Role::Primary),
            win("WK", Role::Secondary, 3.0, 6 * 86400, 10080),
        ];
        let readings = vec![codex_reading(windows)];
        assert_eq!(menu_bar_title(&readings), "--/03");

        // And the 5h auto-ping must NOT arm off the weekly reset.
        assert_eq!(primary_reset(&readings, "codex"), None);
    }

    #[test]
    fn critical_window_marks_the_compact_used_value() {
        let windows = vec![
            win("5H", Role::Primary, 98.0, 3600, 300),
            win("WK", Role::Secondary, 20.0, 3 * 86400, 10080),
        ];
        let title = menu_bar_title(&[codex_reading(windows)]);
        assert_eq!(title, "98!/20");
    }

    /// The Claude auto-ping arms off the CLI account's Primary (5h) window
    /// only — never the weekly reset, an errored reading, or another id.
    #[test]
    fn claude_ping_arms_off_the_cli_primary_window_only() {
        let weekly_only = vec![
            empty_window("5H", Role::Primary),
            win("WK", Role::Secondary, 70.0, 86400, 10080),
        ];
        assert_eq!(
            primary_reset(
                &[claude_reading("claude-cli", true, weekly_only, None)],
                "claude-cli"
            ),
            None
        );
        assert_eq!(
            primary_reset(
                &[claude_reading(
                    "claude-cli",
                    true,
                    Vec::new(),
                    Some("token expired")
                )],
                "claude-cli"
            ),
            None
        );

        let readings = vec![
            codex_reading(codex_windows()),
            claude_reading("claude-cli", true, claude_windows(), None),
        ];
        assert_eq!(primary_reset(&readings, "claude-cli"), Some(NOW + 7800));
        assert_eq!(primary_reset(&readings, "codex"), Some(NOW + 3720));
    }

    #[test]
    fn window_without_reset_time_marks_pace_unknown() {
        let (kind, rel, at, _tooltip, progress, time_known) =
            window_view(NOW, 42.0, None, Some(300), false, "5-hour limit");
        assert_eq!(kind, ResetRelKind::Unknown);
        assert_eq!(rel, "", "structured field is empty for anything but Known");
        assert_eq!(at, "");
        assert_eq!(progress, 0.0);
        assert!(!time_known);
    }

    #[test]
    fn fresh_window_keeps_a_visible_time_marker() {
        let (kind, rel, _at, _tooltip, progress, time_known) = window_view(
            NOW,
            0.0,
            Some(NOW + 300 * 60),
            Some(300),
            false,
            "5-hour limit",
        );
        assert_eq!(kind, ResetRelKind::Known);
        assert_eq!(rel, "5h 0m");
        assert_eq!(progress, 0.0);
        assert!(time_known);
    }

    #[test]
    fn reset_timestamp_without_window_length_marks_pace_unknown() {
        let (_kind, _rel, _at, tooltip, progress, time_known) =
            window_view(NOW, 42.0, Some(NOW + 3600), None, false, "5-hour limit");
        assert_eq!(progress, 0.0);
        assert!(!time_known);
        assert!(
            tooltip.contains("resets in 1h 0m"),
            "tooltip keeps the countdown: {tooltip}"
        );
    }

    #[test]
    fn header_status_is_not_live_without_a_fresh_provider() {
        assert_eq!(
            header_status(false, false, false, false),
            ("reading…", false)
        );
        assert_eq!(header_status(false, false, true, false), ("no data", false));
        assert_eq!(header_status(true, false, true, false), ("LIVE", true));
        assert_eq!(header_status(false, true, true, false), ("STALE", false));
    }

    /// The third answer: every provider signed out, or every plugin
    /// disabled, still leaves `has_provider_reading` false — `readings()`
    /// drops a "no credentials" row so completely that it reads exactly
    /// like nothing having been fetched yet. Without `all_enabled_have_reported`
    /// the header cannot tell the two apart, and says "reading…" forever for
    /// a machine that will never have anything else to say.
    #[test]
    fn header_status_says_no_data_once_every_enabled_plugin_has_reported_with_nothing_to_show() {
        assert_eq!(
            header_status(false, false, false, true),
            ("no data", false),
            "a completed pass with nothing live must not read as still fetching"
        );
        assert_eq!(
            header_status(false, false, false, false),
            ("reading…", false),
            "genuinely nothing fetched yet is unchanged"
        );
    }

    // ── merge (`readings()`) ─────────────────────────────────────────────

    /// Raw TOML text for a minimal valid manifest — factored out of
    /// [`stub_manifest`] so the id → path tests below can write it straight
    /// to a temp file without round-tripping through a parsed manifest.
    fn stub_manifest_toml(id: &str, order: i64) -> String {
        format!(
            r#"
            id         = "{id}"
            name       = "{id}"
            menu_label = "{id}"
            order      = {order}
            engine     = "log-file"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode = "assumed"
            assumed = 300
            [windows.source]
            used_percent_path = "p"
            resets_at_path = "r"
            [logfile]
            root = "~/.x"
            glob = "*.jsonl"
            container_key = "rate_limits"
            "#
        )
    }

    fn stub_manifest(id: &str, order: i64) -> PluginManifest {
        PluginManifest::from_str(&stub_manifest_toml(id, order)).expect("valid stub manifest")
    }

    fn stub_reading(id: &str) -> ProviderReading {
        ProviderReading {
            id: id.into(),
            name: id.into(),
            short: id.into(),
            tag: None,
            account: None,
            observation: None,
            windows: vec![win("5H", Role::Primary, 1.0, 100, 300)],
            balances: Vec::new(),
            error: None,
            token_renewal: TokenRenewal::No,
            quota_status: None,
            in_menu_bar: true,
            bare_when_sole: false,
        }
    }

    #[test]
    fn observed_readings_are_current_only_inside_their_engine_cadence() {
        let mut http = stub_manifest("http", 10);
        http.engine = EngineKind::HttpApi;
        http.refresh_secs = 60;
        let mut reading = stub_reading("http");

        assert_eq!(
            reading_freshness(Some(&http), &reading, NOW),
            ReadingFreshness::Unknown,
            "a response without a trustworthy observation time is never LIVE"
        );

        reading.observation = Some(ReadingObservation {
            sampled_at: NOW - 120,
            held_after_failure: false,
        });
        assert_eq!(
            reading_freshness(Some(&http), &reading, NOW),
            ReadingFreshness::Current {
                sampled_at: NOW - 120
            }
        );

        reading.observation = Some(ReadingObservation {
            sampled_at: NOW - 121,
            held_after_failure: false,
        });
        assert_eq!(
            reading_freshness(Some(&http), &reading, NOW),
            ReadingFreshness::StaleKnown { age_secs: 121 }
        );

        reading.observation = Some(ReadingObservation {
            sampled_at: NOW - 1,
            held_after_failure: true,
        });
        assert_eq!(
            reading_freshness(Some(&http), &reading, NOW),
            ReadingFreshness::StaleKnown { age_secs: 1 },
            "a cached result held after a transient failure is immediately stale"
        );

        reading.observation = Some(ReadingObservation {
            sampled_at: NOW + 1,
            held_after_failure: false,
        });
        assert_eq!(
            reading_freshness(Some(&http), &reading, NOW),
            ReadingFreshness::Unknown,
            "a future source timestamp cannot be presented as live"
        );

        let mut log = stub_manifest("log", 20);
        log.refresh_secs = 60;
        reading.observation = Some(ReadingObservation {
            sampled_at: NOW - 900,
            held_after_failure: false,
        });
        assert_eq!(
            reading_freshness(Some(&log), &reading, NOW),
            ReadingFreshness::Current {
                sampled_at: NOW - 900
            },
            "event-driven logs retain the fifteen-minute floor"
        );
        reading.observation = Some(ReadingObservation {
            sampled_at: NOW - 901,
            held_after_failure: false,
        });
        assert_eq!(
            reading_freshness(Some(&log), &reading, NOW),
            ReadingFreshness::StaleKnown { age_secs: 901 }
        );

        reading.observation = Some(ReadingObservation {
            sampled_at: NOW,
            held_after_failure: false,
        });
        reading.windows[0].resets_at = Some(NOW);
        assert_eq!(
            reading_freshness(Some(&log), &reading, NOW),
            ReadingFreshness::StaleKnown { age_secs: 0 },
            "a response containing only expired window figures cannot forecast a new rollout"
        );
    }

    #[test]
    fn readings_preserve_plugin_manifest_order_across_multiple_plugins() {
        let plugins = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let mut cache = HashMap::new();
        // Insert in reverse-of-manifest order to prove the output follows
        // `plugins`, not insertion order.
        cache.insert("beta".to_string(), vec![stub_reading("beta")]);
        cache.insert("alpha".to_string(), vec![stub_reading("alpha")]);

        let out = readings(&plugins, &cache);
        assert_eq!(
            out.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
    }

    #[test]
    fn readings_sets_bare_when_sole_only_for_the_smallest_order_plugin() {
        let plugins = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![stub_reading("alpha")]);
        cache.insert("beta".to_string(), vec![stub_reading("beta")]);

        let out = readings(&plugins, &cache);
        assert!(out.iter().find(|r| r.id == "alpha").unwrap().bare_when_sole);
        assert!(!out.iter().find(|r| r.id == "beta").unwrap().bare_when_sole);
    }

    #[test]
    fn a_delivered_built_in_is_not_delivered_again_after_the_user_removes_it() {
        // The flag says a manifest may arrive; the *marker* is what makes that
        // a decision taken once. Tested through the caller that owns the
        // marker, because a test that flips the flag by hand proves only that
        // the flag is read.
        let dir = std::env::temp_dir().join(format!(
            "tickover-deliver-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("codex.toml"), "# somebody else's\n").expect("existing manifest");

        // The marker lives in the user's config, not in `dir`, so this test
        // states the state it needs rather than inheriting whatever another
        // test left. (Under the fake HOME every test runs in, that config is a
        // scratch file — but "runs in any order" is the property being kept.)
        config::set_builtin_migrated("grok", "");

        upgrade_builtin_manifests(&dir);
        assert!(
            dir.join("grok.toml").exists(),
            "a new built-in reaches an existing install"
        );

        // The user does not want it. Removing it must stick: the marker
        // already records that this version's decision was made.
        std::fs::remove_file(dir.join("grok.toml")).expect("remove");
        upgrade_builtin_manifests(&dir);
        assert!(
            !dir.join("grok.toml").exists(),
            "a manifest the user deleted must not come back on the next launch"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The branch that used to be the only silent one. Walks the three states
    /// a built-in can be in, in the order a real install reaches them, and
    /// checks the log rather than a return value — `diag::take_recorded` exists
    /// so that "this branch writes a line" is a claim a test can hold to.
    ///
    /// The expected text is asked of `decided_yet_absent` rather than spelled
    /// out here: what is under test is that the line reaches the log from the
    /// right branch, not how it is worded.
    #[test]
    fn a_built_in_that_is_settled_and_missing_says_so_on_every_launch() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-absent-note-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        // The markers live in config, not in `dir`. Measured (`cargo test`,
        // `--test-threads=1`, and `--test-threads=1 --nocapture` all give a
        // thread per test, hence a scratch config per test) they are this
        // test's own — but that is libtest's behaviour, not its promise, so
        // the precondition is stated instead of inherited. The neighbour above
        // does the same, for the same reason.
        // `""` clears the decision because the marker is compared to
        // `to_version` by **equality** (`upgrade_builtin_manifests`), so any
        // value that is not a shipped version reads as "not decided". Written
        // down rather than assumed: a marker compared by version *order* some
        // day would keep this test green while meaning something else.
        for upgrade in seed::BUILTIN_UPGRADES {
            config::set_builtin_migrated(upgrade.id, "");
        }
        let by_id = |id: &str| {
            seed::BUILTIN_UPGRADES
                .iter()
                .find(|u| u.id == id)
                .expect("a built-in with this id")
        };
        let _ = diag::take_recorded();

        // Launch 1, empty folder. The built-ins that ship
        // `deliver_if_absent = true` arrive and say nothing about being gone;
        // the ones that do not are settled where they stand, and that is the
        // sentence.
        upgrade_builtin_manifests(&dir);
        let first = diag::take_recorded();
        // Both directions, against the log itself. The negative half is the
        // one that catches the opposite regression — a note hoisted out of its
        // condition, filling a healthy install's log every launch — and it can
        // only be written because `absent_note` does not consult the disk.
        logged_exactly_for(&dir, &first);
        for id in ["codex", "claude"] {
            assert!(
                first.contains(&absent_note(by_id(id))),
                "{id} was left absent and unmentioned: {first:?}"
            );
        }

        // Launch 2, nothing changed. Said again, because the person reading
        // the log is not necessarily the person who was there for launch 1.
        upgrade_builtin_manifests(&dir);
        let second = diag::take_recorded();
        assert!(
            second.contains(&absent_note(by_id("codex"))),
            "the note is not a one-off: {second:?}"
        );
        logged_exactly_for(&dir, &second);

        // The state that cost a provider: the decision is recorded, the file
        // is gone. Deleting it is legitimate and still honoured — the loop
        // does not put it back — but the log now answers "where did it go".
        std::fs::remove_file(dir.join("grok.toml")).expect("remove");
        upgrade_builtin_manifests(&dir);
        let third = diag::take_recorded();
        assert!(
            third.contains(&absent_note(by_id("grok"))),
            "a settled built-in gone missing: {third:?}"
        );
        assert!(!dir.join("grok.toml").exists(), "and it stays deleted");
        logged_exactly_for(&dir, &third);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A dangling symlink at a built-in's path — a directory entry exists,
    /// but nothing behind it can be read — must not be settled the way
    /// `Absent` is: whatever the obstruction is may clear before the next
    /// launch (the symlink's target remounting, say), and once
    /// `builtin_migrated` records this version's decision as made,
    /// `deliver_if_absent` never gets another chance to act on it. Unix-only:
    /// planting a dangling symlink is what reaches `UpgradeAction::Unreadable`
    /// without a platform-specific way to make an unreadable file otherwise.
    #[test]
    #[cfg(unix)]
    fn an_unreadable_built_in_is_retried_rather_than_settled() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-unreadable-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        let grok = seed::BUILTIN_UPGRADES
            .iter()
            .find(|u| u.id == "grok")
            .expect("grok ships as a built-in");
        // "" here means "not yet decided for this version" — the same
        // sentinel `a_built_in_that_is_settled_and_missing_says_so_on_every_launch`
        // uses above, and for the same reason: the marker is compared to
        // `to_version` by equality, so any other value reads as undecided.
        config::set_builtin_migrated("grok", "");
        std::os::unix::fs::symlink(dir.join("nowhere"), dir.join(grok.file))
            .expect("plant a dangling symlink");

        let _ = diag::take_recorded();
        upgrade_builtin_manifests(&dir);
        let first = diag::take_recorded();
        assert!(
            first
                .iter()
                .any(|l| l.contains(grok.file) && l.contains("could not be read")),
            "expected the unreadable note: {first:?}"
        );
        assert_eq!(
            config::builtin_migrated("grok").as_deref(),
            Some(""),
            "not settled — must be retried, not decided, while unreadable"
        );

        // Retried on the very next launch, not skipped because a decision was
        // wrongly recorded the first time.
        let _ = diag::take_recorded();
        upgrade_builtin_manifests(&dir);
        let second = diag::take_recorded();
        assert!(
            second
                .iter()
                .any(|l| l.contains(grok.file) && l.contains("could not be read")),
            "still unreadable, still not settled: {second:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The regression `remove_plugin_keys` keeping `builtin_migrated` exists
    /// for. `grok` ships `deliver_if_absent = true`, so before that fix,
    /// clearing the marker on Remove was indistinguishable from "never
    /// migrated": the very next launch's `upgrade_builtin` would read
    /// `Absent` off an empty `dir`, treat that as a first install, and write
    /// `grok.toml` straight back — undoing the Remove the user just asked
    /// for.
    ///
    /// Runs the real launch sequence ([`seed_and_upgrade_builtins`], not
    /// `upgrade_builtin_manifests` alone) on a `dir` with the other four
    /// built-ins present and only `grok` missing — the shape a single Remove
    /// actually leaves. `has_any_toml` would already have stood the seed step
    /// down here even before the fix below (four files are still `*.toml`), so
    /// this is the case the fix must not regress, not the one it fixes; the
    /// next test is the one that fixes.
    #[test]
    fn removing_a_plugin_keeps_the_marker_so_the_seed_step_does_not_re_deliver_it() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-remove-keeps-marker-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        let grok = seed::BUILTIN_UPGRADES
            .iter()
            .find(|u| u.id == "grok")
            .expect("grok ships as a built-in");

        // Settled at the current version for every built-in, the way a real
        // launch leaves them — and the other four still have their file.
        for upgrade in seed::BUILTIN_UPGRADES {
            config::set_builtin_migrated(upgrade.id, upgrade.to_version);
            if upgrade.id != "grok" {
                std::fs::write(dir.join(upgrade.file), "# a settled built-in\n")
                    .expect("existing manifest");
            }
        }

        // Remove: the plugin's generic keys go, but the migration marker must
        // survive it.
        config::remove_plugin_keys("grok");
        assert_eq!(
            config::builtin_migrated("grok").as_deref(),
            Some(grok.to_version),
            "removing the plugin must not clear the migration marker"
        );

        // No `grok.toml` on disk — the user removed it. The next launch's
        // seed step must leave it that way.
        seed_and_upgrade_builtins(&dir);
        assert!(
            !dir.join("grok.toml").exists(),
            "a plugin the user removed must not come back after Remove"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The shape `has_any_toml` alone could not tell apart from a
    /// never-seeded machine — every built-in removed at once, so `dir` holds
    /// no `*.toml` at all. `seed_if_empty` used to read that emptiness as
    /// "seed", undoing the removal in full on the very next launch. Runs the
    /// real launch sequence, on an empty `dir`, with every marker already
    /// settled — a fresh install's absence of markers is [`truly_fresh_install`]'s
    /// own test below.
    #[test]
    fn removing_every_built_in_at_once_keeps_them_all_gone_on_the_next_launch() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-remove-all-five-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        // Settled at the current version, the way a real prior launch left
        // them — and then the user removed every one of the five files.
        for upgrade in seed::BUILTIN_UPGRADES {
            config::set_builtin_migrated(upgrade.id, upgrade.to_version);
        }
        assert!(
            !truly_fresh_install(),
            "every built-in has a marker: this is a settled install, not a fresh one"
        );

        seed_and_upgrade_builtins(&dir);
        for upgrade in seed::BUILTIN_UPGRADES {
            assert!(
                !dir.join(upgrade.file).exists(),
                "{} must not come back: removing every manifest at once is still a removal",
                upgrade.file
            );
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The other half: a machine that has genuinely never launched before —
    /// no marker for any built-in — must still receive every one of them,
    /// through the very same launch sequence the test above proves does
    /// *not* re-deliver a removed one.
    #[test]
    fn a_truly_fresh_install_is_seeded_with_every_built_in() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-fresh-install-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert!(
            truly_fresh_install(),
            "a scratch config with no markers at all is what a fresh install looks like"
        );

        seed_and_upgrade_builtins(&dir);
        for upgrade in seed::BUILTIN_UPGRADES {
            assert!(
                dir.join(upgrade.file).exists(),
                "{} must reach a machine that has never made this decision before",
                upgrade.file
            );
            assert_eq!(
                config::builtin_migrated(upgrade.id).as_deref(),
                Some(upgrade.to_version),
                "the launch that seeds a built-in also settles its marker"
            );
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A seed that cannot write must not settle `codex`/`claude` as "the user
    /// deleted it": both ship `deliver_if_absent = false` (an install without
    /// them is assumed to have removed them on purpose — see
    /// `seed::BUILTIN_UPGRADES`), so `upgrade_builtin_manifests` reads the
    /// still-empty `dir` the seed step left behind as exactly that, settles
    /// the marker, and neither headline provider ever gets a second launch to
    /// try again. Unix-only: a read-only directory is the least contrived way
    /// to make the seed step's own write fail without touching `seed.rs`.
    #[test]
    #[cfg(unix)]
    fn a_seed_write_failure_does_not_settle_the_built_ins_that_never_redeliver() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "tickover-seed-write-failure-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert!(
            truly_fresh_install(),
            "a scratch config with no markers at all is what a fresh install looks like"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
            .expect("deny writes into the plugins directory");

        seed_and_upgrade_builtins(&dir);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("restore permissions for the assertions and cleanup below");

        for id in ["codex", "claude"] {
            assert!(
                config::builtin_migrated(id).is_none(),
                "{id} must stay undecided after a launch that could not write it \
                 — settling it here reads exactly like the user having deleted it"
            );
            assert!(
                !dir.join(format!("{id}.toml")).exists(),
                "{id}.toml must not exist — the write that would have created it failed"
            );
        }

        // The next launch, disk trouble gone: both reach the machine as if
        // this were still the fresh install it always was.
        seed_and_upgrade_builtins(&dir);
        for id in ["codex", "claude"] {
            assert!(
                dir.join(format!("{id}.toml")).exists(),
                "{id}.toml must reach the machine once the disk is writable again"
            );
            assert!(
                config::builtin_migrated(id).is_some(),
                "{id} is settled once it actually reaches disk"
            );
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The narrower failure the test above does not reach: one obstructed
    /// name in a directory that is otherwise perfectly writable must not
    /// cost the other four built-ins their delivery. Planting a directory
    /// (rather than `chmod`ing the whole plugins folder, as the test above
    /// does) is also what makes this cross-platform: `grok` ships
    /// `deliver_if_absent = true`, so clearing the obstruction later lets it
    /// self-heal through the ordinary upgrade pass, with no second seed
    /// attempt needed — this install stops being `truly_fresh_install` the
    /// moment the other four settle.
    #[test]
    fn a_seed_write_failure_for_one_name_does_not_block_the_other_four() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-seed-one-blocked-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert!(
            truly_fresh_install(),
            "a scratch config with no markers at all is what a fresh install looks like"
        );
        // `has_any_toml` does not count a directory (it is not a file), so
        // planting one here still leaves this read as "nothing seeded yet".
        std::fs::create_dir_all(dir.join("grok.toml")).expect("plant a directory in its place");

        seed_and_upgrade_builtins(&dir);

        let grok = seed::BUILTIN_UPGRADES
            .iter()
            .find(|u| u.id == "grok")
            .expect("grok ships as a built-in");
        assert!(
            config::builtin_migrated("grok").is_none(),
            "the obstructed name must stay undecided, not settled as though deleted"
        );
        for upgrade in seed::BUILTIN_UPGRADES {
            if upgrade.id == "grok" {
                continue;
            }
            assert!(
                dir.join(upgrade.file).is_file(),
                "{} must still be delivered even though grok.toml was blocked",
                upgrade.file
            );
            assert_eq!(
                config::builtin_migrated(upgrade.id).as_deref(),
                Some(upgrade.to_version),
                "{} must be settled even though a sibling name failed",
                upgrade.id
            );
        }

        // Retried on the next launch, obstruction still in place: still
        // undecided, not settled the wrong way and not forgotten either.
        seed_and_upgrade_builtins(&dir);
        assert!(
            config::builtin_migrated("grok").is_none(),
            "still undecided a launch later, while the obstruction remains"
        );

        // Clear it: the very next launch's upgrade pass delivers `grok` the
        // same way it would reach an install that never had it at all.
        std::fs::remove_dir_all(dir.join("grok.toml")).expect("clear the obstruction");
        seed_and_upgrade_builtins(&dir);
        assert!(
            dir.join("grok.toml").is_file(),
            "grok.toml must reach the machine once the obstruction is gone"
        );
        assert_eq!(
            config::builtin_migrated("grok").as_deref(),
            Some(grok.to_version),
            "grok is settled once it actually reaches disk"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The same obstruction, but at a name that ships
    /// `deliver_if_absent = false` (`claude`) — and, unlike the `grok` case
    /// above, this one does not end in a full recovery once the obstruction
    /// is gone. The other four settling on the obstructed launch is what
    /// ends `truly_fresh_install`, so no later launch ever calls
    /// `seed_if_empty` again to retry `claude` specifically; once the
    /// directory is removed, `upgrade_builtin` reads a plain `Absent` there
    /// — indistinguishable from the user having deleted a delivered copy —
    /// and `deliver_if_absent = false` means that settles for good, with the
    /// file never actually written. Pinned here rather than left to be
    /// rediscovered: closing it needs `truly_fresh_install`'s all-or-nothing
    /// marker to track names rather than the whole install, which is a
    /// larger change than this one name's seed step.
    #[test]
    fn a_seed_write_failure_for_a_never_redelivered_name_does_not_block_the_other_four() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-seed-one-blocked-never-redelivered-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert!(
            truly_fresh_install(),
            "a scratch config with no markers at all is what a fresh install looks like"
        );
        std::fs::create_dir_all(dir.join("claude.toml")).expect("plant a directory in its place");

        seed_and_upgrade_builtins(&dir);

        assert!(
            config::builtin_migrated("claude").is_none(),
            "the obstructed name must stay undecided, not settled as though deleted"
        );
        for upgrade in seed::BUILTIN_UPGRADES {
            if upgrade.id == "claude" {
                continue;
            }
            assert!(
                dir.join(upgrade.file).is_file(),
                "{} must still be delivered even though claude.toml was blocked",
                upgrade.file
            );
            assert_eq!(
                config::builtin_migrated(upgrade.id).as_deref(),
                Some(upgrade.to_version),
                "{} must be settled even though a sibling name failed",
                upgrade.id
            );
        }

        // Retried on the next launch, obstruction still in place.
        seed_and_upgrade_builtins(&dir);
        assert!(
            config::builtin_migrated("claude").is_none(),
            "still undecided a launch later, while the obstruction remains"
        );
        assert!(
            !dir.join("claude.toml").is_file(),
            "still just the planted directory — nothing this call may not make"
        );

        // Clearing the obstruction here does not self-heal `claude` the way
        // it does `grok` above: this install stopped being
        // `truly_fresh_install` the moment the other four settled, so this
        // launch's upgrade pass, not another seed attempt, is what sees the
        // now-empty path — and reads it exactly like a deliberate deletion.
        std::fs::remove_dir_all(dir.join("claude.toml")).expect("clear the obstruction");
        seed_and_upgrade_builtins(&dir);
        assert!(
            !dir.join("claude.toml").is_file(),
            "never written — `deliver_if_absent = false` never promotes `Absent`"
        );
        assert!(
            config::builtin_migrated("claude").is_some(),
            "settled anyway: indistinguishable, from this path alone, from the user \
             having deleted a copy that was actually delivered"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every built-in whose file is missing from `dir` is named in `logged`,
    /// and **no** built-in whose file is there is.
    fn logged_exactly_for(dir: &std::path::Path, logged: &[String]) {
        for upgrade in seed::BUILTIN_UPGRADES {
            let note = absent_note(upgrade);
            let on_disk = dir.join(upgrade.file).exists();
            assert_eq!(
                logged.contains(&note),
                !on_disk,
                "{} is {} disk, so the log {} name it: {logged:?}",
                upgrade.file,
                if on_disk { "on" } else { "off" },
                if on_disk { "must not" } else { "must" }
            );
        }
    }

    #[test]
    fn a_provider_with_only_balances_does_not_take_the_bare_tray_slot() {
        // A reading whose windows are cleared (a stand-in for a
        // balances-only provider — Copilot's paid plan is one) contributes
        // nothing to the tray title's numbers. If it took the bare slot
        // anyway, the provider that *does* print numbers would start
        // printing them with its label back on (`Cx 96/80` where the bare
        // slot would otherwise print `96/80`), and a lone balances-only
        // provider would render the bare word "Tickover". Grok's real manifest
        // keeps its own window out of the menu-bar title *and* out of the
        // bare slot — it is `role = "extra"`, and neither `chunk_pair`
        // (title numbers) nor the bare-slot search above admits anything
        // but a `primary`/`secondary` window; see
        // `an_extra_only_reading_does_not_take_the_bare_tray_slot_either`
        // for that second claim on Grok's own shape rather than this stub.
        let plugins = vec![stub_manifest("grok", 5), stub_manifest("codex", 10)];
        let mut cache = HashMap::new();
        let mut balances_only = stub_reading("grok");
        balances_only.windows.clear();
        balances_only.balances = vec![tickover::model::Balance {
            key: "monthly:".into(),
            label: "Month".into(),
            used: Some(tickover::model::BalanceAmount::Number {
                value: 12.0,
                unit: None,
            }),
            cap: None,
            remaining: None,
            stated_percent: None,
            period_end: None,
            limit_reached: None,
            unlimited: false,
        }];
        cache.insert("grok".to_string(), vec![balances_only]);
        cache.insert("codex".to_string(), vec![stub_reading("codex")]);

        let out = readings(&plugins, &cache);
        assert!(
            !out.iter().find(|r| r.id == "grok").unwrap().bare_when_sole,
            "a reading with no window has no numbers for a bare title"
        );
        assert!(
            out.iter().find(|r| r.id == "codex").unwrap().bare_when_sole,
            "the slot goes to the first provider that actually reports a window"
        );
    }

    /// Grok's own shape, not the cleared-windows stub above: a real
    /// `role = "extra"` window is present, so `!r.windows.is_empty()` alone
    /// would wrongly seat it — the gap the bare-slot search's `Role::Extra`
    /// filter exists to close. An `extra` window prints no title numbers
    /// (`menu_bar_title`'s `chunk_pair` reads only `primary`/`secondary`),
    /// so a lower-order provider reporting only one must not take the slot
    /// from a higher-order provider that reports an actual subscription
    /// window.
    #[test]
    fn an_extra_only_reading_does_not_take_the_bare_tray_slot_either() {
        let plugins = vec![stub_manifest("grok", 5), stub_manifest("codex", 10)];
        let mut cache = HashMap::new();
        let mut extra_only = stub_reading("grok");
        extra_only.windows = vec![win("Credits used", Role::Extra, 1.0, 100, 10_080)];
        cache.insert("grok".to_string(), vec![extra_only]);
        cache.insert("codex".to_string(), vec![stub_reading("codex")]);

        let out = readings(&plugins, &cache);
        assert!(
            !out.iter().find(|r| r.id == "grok").unwrap().bare_when_sole,
            "an extra-role window prints no title numbers, so it must not \
             take the slot"
        );
        assert!(
            out.iter().find(|r| r.id == "codex").unwrap().bare_when_sole,
            "the slot goes to the first provider with a primary/secondary window"
        );
    }

    #[test]
    fn readings_drops_no_credentials_found_reading_entirely() {
        let plugins = vec![stub_manifest("alpha", 10)];
        let mut absent = stub_reading("alpha");
        absent.error = Some("no credentials found".to_string());
        absent.windows.clear();
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![absent]);

        assert!(
            readings(&plugins, &cache).is_empty(),
            "an absent surface must not produce a row at all"
        );
    }

    #[test]
    fn readings_keeps_other_error_messages_inline() {
        let plugins = vec![stub_manifest("alpha", 10)];
        let mut errored = stub_reading("alpha");
        errored.error = Some("token expired".to_string());
        errored.windows.clear();
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![errored]);

        let out = readings(&plugins, &cache);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].error.as_deref(), Some("token expired"));
    }

    // ── readings_with — opt-in surface filtering (fix 3) ──────────────────

    fn claude_surface_reading(surface_id: &str) -> ProviderReading {
        ProviderReading {
            id: surface_reading_id("claude", surface_id),
            name: "Claude".into(),
            short: "Cl".into(),
            tag: None,
            account: None,
            observation: None,
            windows: vec![win("5H", Role::Primary, 1.0, 100, 300)],
            balances: Vec::new(),
            error: None,
            token_renewal: TokenRenewal::No,
            quota_status: None,
            in_menu_bar: surface_id != "desktop",
            bare_when_sole: false,
        }
    }

    /// A desktop reading already sitting in the cache (e.g. a fetch that was
    /// in flight when the user toggled the opt-in off, and only landed
    /// afterwards) must not show once the surface is no longer active —
    /// `readings_with` filters at read time, not fetch time.
    #[test]
    fn readings_with_drops_a_cached_reading_whose_opt_in_surface_is_now_inactive() {
        let plugins = vec![claude_like_two_surface_manifest()];
        let mut cache = HashMap::new();
        cache.insert(
            "claude".to_string(),
            vec![
                claude_surface_reading("cli"),
                claude_surface_reading("desktop"),
            ],
        );

        let out = readings_with(
            &plugins,
            &cache,
            |m| active_surface_ids_with(m, false),
            |_| true,
        );
        assert_eq!(
            out.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["claude-cli"],
            "the stale desktop reading must disappear immediately, even though it's still cached"
        );
    }

    /// The mirror case: while the opt-in surface is active, its cached
    /// reading is kept.
    #[test]
    fn readings_with_keeps_a_cached_reading_whose_opt_in_surface_is_active() {
        let plugins = vec![claude_like_two_surface_manifest()];
        let mut cache = HashMap::new();
        cache.insert(
            "claude".to_string(),
            vec![
                claude_surface_reading("cli"),
                claude_surface_reading("desktop"),
            ],
        );

        let out = readings_with(
            &plugins,
            &cache,
            |m| active_surface_ids_with(m, true),
            |_| true,
        );
        assert_eq!(
            out.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["claude-cli", "claude-desktop"]
        );
    }

    // ── readings_with — disabled-plugin filter + bare-follows-visible ─────

    /// A disabled plugin must not surface a reading even when its cache slot
    /// still holds one (fix 5 — the explicit `enabled` gate is defense over
    /// the emptied-cache-slot invariant). And with the lower-order plugin
    /// disabled, the remaining visible plugin becomes the bare one (fix 4).
    #[test]
    fn readings_with_drops_a_disabled_plugin_and_promotes_the_visible_one_to_bare() {
        let plugins = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![stub_reading("alpha")]);
        cache.insert("beta".to_string(), vec![stub_reading("beta")]);

        let out = readings_with(
            &plugins,
            &cache,
            |m| active_surface_ids_with(m, true),
            |m| m.id != "alpha",
        );
        assert_eq!(
            out.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["beta"],
            "the disabled alpha must not contribute a reading"
        );
        assert!(
            out[0].bare_when_sole,
            "the sole visible plugin must be bare, not the disabled lower-order one"
        );
    }

    /// While every plugin is visible the smallest-order one (alpha) stays
    /// bare — the fix-4 change must not disturb the existing behaviour.
    #[test]
    fn readings_with_keeps_the_lowest_order_visible_plugin_bare() {
        let plugins = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![stub_reading("alpha")]);
        cache.insert("beta".to_string(), vec![stub_reading("beta")]);

        let out = readings_with(
            &plugins,
            &cache,
            |m| active_surface_ids_with(m, true),
            |_| true,
        );
        assert!(out.iter().find(|r| r.id == "alpha").unwrap().bare_when_sole);
        assert!(!out.iter().find(|r| r.id == "beta").unwrap().bare_when_sole);
    }

    /// A plugin with no cache entry at all — never fetched, not merely
    /// filtered out of `readings()` — is what keeps this `false`; every
    /// enabled plugin needs its own entry, whatever that entry contains.
    #[test]
    fn every_enabled_plugin_has_reported_needs_a_cache_entry_for_each_one() {
        let plugins = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![stub_reading("alpha")]);

        assert!(
            !every_enabled_plugin_has_reported(&plugins, &cache, |_| true),
            "beta has no cache entry yet"
        );

        cache.insert("beta".to_string(), Vec::new());
        assert!(
            every_enabled_plugin_has_reported(&plugins, &cache, |_| true),
            "an empty Vec is still a reported fetch — the row was just filtered out of it"
        );
    }

    /// A disabled plugin is never waited on — the cache slot it never fills
    /// must not hold the answer back for the providers that are enabled.
    #[test]
    fn every_enabled_plugin_has_reported_skips_disabled_plugins() {
        let plugins = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let mut cache = HashMap::new();
        cache.insert("alpha".to_string(), vec![stub_reading("alpha")]);

        assert!(
            every_enabled_plugin_has_reported(&plugins, &cache, |m| m.id == "alpha"),
            "beta is disabled — its missing cache entry must not count against the answer"
        );
    }

    /// No enabled plugin at all is vacuously "everyone has reported" —
    /// exactly the state a fresh header must not read as still fetching.
    #[test]
    fn every_enabled_plugin_has_reported_is_true_with_no_enabled_plugin() {
        let plugins = vec![stub_manifest("alpha", 10)];
        let cache = HashMap::new();
        assert!(every_enabled_plugin_has_reported(&plugins, &cache, |_| {
            false
        }));
    }

    // ── dynamic sub-account rows (log-file multi-account) ─────────────────

    #[test]
    fn surface_id_active_routes_dynamic_subaccounts_via_their_surface_base() {
        let active: HashSet<String> = ["codex".to_string(), "claude".to_string()]
            .into_iter()
            .collect();
        // Plain surface ids match exactly, as before.
        assert!(surface_id_active("codex", &active));
        assert!(
            !surface_id_active("claude-desktop", &active),
            "a distinct surface still needs to be active"
        );
        // A "#"-suffixed sub-account is active whenever its surface base is.
        assert!(surface_id_active("codex#plus", &active));
        assert!(
            !surface_id_active("gemini#x", &active),
            "an inactive base doesn't route its sub-accounts"
        );
    }

    /// A log-file plugin's cache can hold a primary reading plus one or more
    /// `"<id>#<account>"` sub-account rows; both must surface as distinct rows.
    #[test]
    fn readings_with_surfaces_a_dynamic_subaccount_row() {
        let plugins = vec![stub_manifest("codex", 10)];
        let mut cache = HashMap::new();
        cache.insert(
            "codex".to_string(),
            vec![stub_reading("codex"), stub_reading("codex#plus")],
        );

        let out = readings_with(
            &plugins,
            &cache,
            |m| active_surface_ids_with(m, true),
            |_| true,
        );
        assert_eq!(
            out.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["codex", "codex#plus"],
            "the sub-account row rides on the plugin's active surface"
        );
    }

    // ── remembered account emails ─────────────────────────────────────────

    // ── active surfaces ───────────────────────────────────────────────────

    fn claude_like_two_surface_manifest() -> PluginManifest {
        let toml = r#"
            id         = "claude"
            name       = "Claude"
            menu_label = "Cl"
            order      = 20
            engine     = "http-api"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode = "assumed"
            assumed = 300
            [windows.source]
            used_percent_path = "utilization"
            resets_at_path = "resets_at"
            [http]
            [[http.request]]
            url = "https://example.com/usage"
            [[surface]]
            id = "cli"
            label = "CLI"
            opt_in = false
            [[surface]]
            id = "desktop"
            label = "Desktop"
            opt_in = true
            in_menu_bar = false
        "#;
        PluginManifest::from_str(toml).expect("valid test manifest")
    }

    #[test]
    fn active_surface_ids_always_include_non_opt_in_and_gate_opt_in_ones() {
        let m = claude_like_two_surface_manifest();
        assert_eq!(active_surface_ids_with(&m, false), vec!["cli".to_string()]);
        assert_eq!(
            active_surface_ids_with(&m, true),
            vec!["cli".to_string(), "desktop".to_string()]
        );
    }

    /// The rule the test above pins through a stand-in — here it is asked of
    /// production [`active_surface_ids`] itself, reading the real
    /// `config::plugin_surface_enabled` rather than a test-supplied bool.
    /// `claude_like_two_surface_manifest`'s `("claude", "desktop")` pair
    /// happens to be the one surface `config` bridges to a legacy key
    /// (`monitor_desktop`) rather than the generic `plugin.<id>.surface.<id>`
    /// one — deliberately kept rather than swapped for an unbridged
    /// id/surface pair, since the bridge is exactly the kind of indirection
    /// this test would otherwise never touch. `config`'s own per-thread test
    /// fallback (see `config::path`) keeps this off the real config file;
    /// both states are set explicitly below rather than relying on either
    /// one being config's unset default.
    #[test]
    fn active_surface_ids_reads_the_opt_in_gate_from_config() {
        let m = claude_like_two_surface_manifest();
        config::set_plugin_surface_enabled(&m.id, "desktop", false);
        assert_eq!(
            active_surface_ids(&m),
            vec!["cli".to_string()],
            "the opt-in surface stays out until config turns it on"
        );
        config::set_plugin_surface_enabled(&m.id, "desktop", true);
        assert_eq!(
            active_surface_ids(&m),
            vec!["cli".to_string(), "desktop".to_string()],
            "config turning it on must be what changes the answer"
        );
    }

    // ── owning_manifest ───────────────────────────────────────────────────

    /// Pinned to the ids [`readings_with`] actually produces, not to the naming
    /// scheme written out a second time. Two independent inverses of the same
    /// scheme is how `required` came to be alive in one engine and dead in the
    /// other; this test fails the moment they drift apart.
    #[test]
    fn owning_manifest_answers_for_every_reading_id_readings_with_can_produce() {
        let plugins = vec![
            stub_manifest("codex", 10),
            claude_like_two_surface_manifest(),
        ];
        let mut cache = HashMap::new();
        cache.insert(
            "codex".to_string(),
            vec![stub_reading("codex"), stub_reading("codex#plus")],
        );
        cache.insert(
            "claude".to_string(),
            vec![
                claude_surface_reading("cli"),
                claude_surface_reading("desktop"),
            ],
        );

        let out = readings_with(
            &plugins,
            &cache,
            |m| active_surface_ids_with(m, true),
            |_| true,
        );
        assert_eq!(
            out.len(),
            4,
            "two plugins, one with a sub-account row and one with two surfaces"
        );
        for r in &out {
            let owner = owning_manifest(&plugins, &r.id)
                .unwrap_or_else(|| panic!("no manifest owns reading {:?}", r.id));
            let expected = if r.id.starts_with("codex") {
                "codex"
            } else {
                "claude"
            };
            assert_eq!(owner.id, expected, "reading {:?}", r.id);
        }
    }

    #[test]
    fn owning_manifest_has_no_answer_for_a_reading_no_manifest_declares() {
        let plugins = vec![stub_manifest("codex", 10)];
        assert!(owning_manifest(&plugins, "gemini").is_none());
        assert!(
            owning_manifest(&plugins, "codex-desktop").is_none(),
            "a surface this manifest does not declare is not its reading"
        );
    }

    /// The forward map flattens a plugin id and a surface id into one string,
    /// so it is not reversible in general: a third-party plugin *named*
    /// `claude-cli` claims the same reading id as plugin `claude`'s `cli`
    /// surface. Answering with either would file one provider's remembered
    /// windows under the other's plugin id — where `remove_plugin_keys` will
    /// not find them on uninstall — and draw one provider's declared windows on
    /// the other's card.
    /// The collision costs both providers their remembered windows, and nothing
    /// on screen says so — so the load has to.
    #[test]
    fn a_reading_id_two_manifests_claim_is_reported_at_load() {
        let plugins = vec![
            claude_like_two_surface_manifest(),
            stub_manifest("claude-cli", 30),
        ];
        assert_eq!(
            colliding_reading_ids(&plugins),
            vec!["claude-cli".to_string()]
        );

        assert!(
            colliding_reading_ids(&[
                claude_like_two_surface_manifest(),
                stub_manifest("codex", 10)
            ])
            .is_empty(),
            "distinct plugins that spell nothing alike are not a collision"
        );
        assert!(
            colliding_reading_ids(std::slice::from_ref(&claude_like_two_surface_manifest()))
                .is_empty(),
            "a plugin is never in collision with itself"
        );
    }

    #[test]
    fn owning_manifest_refuses_a_reading_id_two_manifests_both_claim() {
        let plugins = vec![
            claude_like_two_surface_manifest(),
            stub_manifest("claude-cli", 30),
        ];
        assert_eq!(
            surface_reading_id("claude", "cli"),
            "claude-cli",
            "the collision this is about"
        );
        assert!(
            owning_manifest(&plugins, "claude-cli").is_none(),
            "ambiguous: no answer is the only safe one"
        );
        assert_eq!(
            owning_manifest(&plugins, "claude-desktop").map(|m| m.id.as_str()),
            Some("claude"),
            "the plugin's other surface is unaffected"
        );
    }

    // ── report_row_id ───────────────────────────────────────────────────────

    /// The bug this function exists to close: a two-surface provider's
    /// history is filed once, under its plugin id, and a report row built
    /// from the `cli` surface's reading id must still land on that same key.
    #[cfg(feature = "history")]
    #[test]
    fn report_row_id_resolves_a_two_surface_readings_plugin_id() {
        let plugins = vec![claude_like_two_surface_manifest()];
        let r = claude_surface_reading("cli");
        assert_eq!(r.id, "claude-cli", "the collision this test is about");
        assert_eq!(
            report_row_id(&plugins, &r),
            "claude",
            "the report must key history lookups on the plugin id, never the reading id"
        );
    }

    // ── first_surface_reading_id ──────────────────────────────────────────

    #[test]
    fn first_surface_reading_id_uses_the_plugin_id_for_a_synthesized_default_surface() {
        let m = stub_manifest("codex", 10);
        assert_eq!(first_surface_reading_id(&m).as_deref(), Some("codex"));
    }

    #[test]
    fn first_surface_reading_id_uses_the_plugin_surface_scheme_for_explicit_surfaces() {
        let m = claude_like_two_surface_manifest();
        assert_eq!(
            first_surface_reading_id(&m).as_deref(),
            Some("claude-cli"),
            "cli is first in manifest order"
        );
    }

    // ── auto-ping de-dup ──────────────────────────────────────────────────

    /// A 5-hour window, `mins` minutes from its reset, as the reading states it.
    const FIVE_H: Option<u64> = Some(300);

    #[test]
    fn ping_due_leaves_a_window_that_is_already_running_alone() {
        assert!(
            !ping_due(Some(3.0), Some(NOW + 300), FIVE_H, 0, 0, NOW),
            "usage on the clock: there is no window left to start"
        );
        assert!(
            !ping_due(Some(0.4), Some(NOW + 300), FIVE_H, 0, 0, NOW),
            "a fraction of a percent is still usage, however it renders"
        );
        assert!(
            !ping_due(Some(f64::NAN), Some(NOW + 300), FIVE_H, 0, 0, NOW),
            "a figure that cannot be read must never spend quota"
        );
    }

    #[test]
    fn ping_due_fires_once_for_an_empty_window_and_not_again() {
        let reset = NOW + 300;
        assert!(
            ping_due(Some(0.0), Some(reset), FIVE_H, 0, 0, NOW),
            "never pinged: due"
        );
        assert!(
            ping_due(None, Some(reset), FIVE_H, 0, 0, NOW),
            "a window reported without data is empty, not busy"
        );
        // The window began 5h before its reset; a ping from inside it counts.
        let started = reset - 5 * 3600;
        assert!(
            !ping_due(Some(0.0), Some(reset), FIVE_H, 0, started + 1, NOW),
            "already pinged inside this window"
        );
        assert!(
            !ping_due(
                Some(0.0),
                Some(reset),
                FIVE_H,
                0,
                started - PING_GRACE_SECS,
                NOW
            ),
            "a ping just before the window began is the one that began it"
        );
        assert!(
            ping_due(
                Some(0.0),
                Some(reset),
                FIVE_H,
                0,
                started - PING_GRACE_SECS - 1,
                NOW
            ),
            "past the grace, the last ping belongs to the window before this one"
        );
    }

    /// The regression this rule exists for: a machine asleep at the boundary
    /// wakes hours later, and the window it slept through is still empty. The
    /// edge rule this replaced armed only within 120 s of the reset, so that
    /// window was never pinged at all.
    #[test]
    fn ping_due_still_fires_for_a_boundary_that_was_slept_through() {
        let reset = NOW + 3600; // four hours into a five-hour window
        assert!(
            ping_due(Some(0.0), Some(reset), FIVE_H, 0, reset - 6 * 3600, NOW),
            "late is not the same as never"
        );
    }

    /// Codex stops reporting the 5-hour window entirely once it has nothing to
    /// report, so after its boundary the reading names no reset at all — the
    /// last one it did state is where the running window began.
    #[test]
    fn ping_due_uses_the_last_stated_reset_when_the_window_vanishes() {
        assert!(ping_due(None, None, None, NOW - 60, 0, NOW));
        assert!(
            !ping_due(None, None, None, NOW + 60, 0, NOW),
            "that boundary hasn't passed yet"
        );
        assert!(
            !ping_due(None, None, None, 0, 0, NOW),
            "nothing was ever stated: no boundary to compare against"
        );
    }

    /// A negative `used_percent` never reaches a real reading — both engines
    /// clamp to 0..100 before a `Window` leaves them — but `ping_due` must not
    /// quietly treat one as "extra empty" if some future engine, or a
    /// hand-built test fixture, ever hands it one anyway: `== 0.0`, not
    /// `<= 0.0`.
    #[test]
    fn ping_due_does_not_treat_a_negative_used_percent_as_empty() {
        assert!(
            !ping_due(Some(-5.0), Some(NOW + 300), FIVE_H, 0, 0, NOW),
            "negative is not zero: a clamp failing upstream must not also fire the ping"
        );
        assert!(
            ping_due(Some(0.0), Some(NOW + 300), FIVE_H, 0, 0, NOW),
            "exactly zero is still the empty state this whole feature is for"
        );
    }

    /// Replays consecutive one-second ticks of the auto-ping loop exactly as
    /// `main`'s timer drives it: `pinged_at` starts unset and is advanced to
    /// the tick's own `now` on every tick `ping_due` fires, never armed once
    /// and left to fire later. Returns how many of the `ticks` starting at
    /// `first_now` actually pinged — the number a storm would have run away
    /// with, and the number [`PING_MIN_INTERVAL_SECS`] and `window_start`'s
    /// bounds are meant to keep small.
    fn replay_ticks(
        used_percent: Option<f64>,
        resets_at: Option<u64>,
        period_minutes: Option<u64>,
        seen_window: u64,
        first_now: u64,
        ticks: u64,
    ) -> u64 {
        let mut pinged_at = 0u64;
        let mut fired = 0u64;
        for i in 0..ticks {
            let now = first_now + i;
            if ping_due(
                used_percent,
                resets_at,
                period_minutes,
                seen_window,
                pinged_at,
                now,
            ) {
                fired += 1;
                pinged_at = now;
            }
        }
        fired
    }

    /// The storming regression the next two tests each name a shape of,
    /// replayed rather than sampled: an honest five-hour window, empty the
    /// moment it starts, ticked over its entire length one second at a time.
    /// Exactly one ping — the one at the boundary — however many ticks that
    /// boundary sits inside.
    #[test]
    fn a_full_honest_window_is_pinged_exactly_once_across_every_tick_inside_it() {
        let start = NOW;
        let reset = start + 5 * 3600;
        let fired = replay_ticks(Some(0.0), Some(reset), FIVE_H, 0, start, reset - start);
        assert_eq!(fired, 1, "one boundary, one ping, whatever the tick count");
    }

    /// One exact shape of that regression: a manifest whose `period.assumed`
    /// (here fed straight in as `period_minutes`, as `ping_window` would
    /// resolve it) is a single minute beside a real reset five hours out.
    /// Pre-fix, `window_start` returned `reset − 60s` — a boundary far in the
    /// future — without ever checking it against `now`, so `pinged_at`
    /// chased that fixed point one tick behind forever: every tick from here
    /// to a minute before the reset fired, on the order of 420 spawned pings
    /// across just this 600-tick replay. Post-fix, `window_start` refuses a
    /// `start` still ahead of `now`, so nothing fires until the real
    /// boundary the bad arithmetic computed is actually reached — the last
    /// minute before the reset — and then only once.
    #[test]
    fn an_implausibly_short_assumed_period_stops_storming_and_fires_once_near_the_true_reset() {
        let reset = NOW + 5 * 3600;
        let one_minute = Some(1u64);
        let fired = replay_ticks(Some(0.0), Some(reset), one_minute, 0, reset - 600, 600);
        assert_eq!(
            fired, 1,
            "the last minute before the reset is the only point `start` is ever reached"
        );
    }

    /// The other shape of that regression: `resets_at` arriving in
    /// milliseconds rather than seconds is still a valid `u64` — one about a
    /// thousand times too large, placing the "reset" millennia away. Pre-fix
    /// that read as a `start` just as far in the future, and the same
    /// unchecked comparison that stormed above fired on every tick without
    /// limit. Post-fix, `now` never reaches anywhere near that `start`, so
    /// nothing fires at all.
    #[test]
    fn resets_at_in_milliseconds_never_fires_let_alone_storms() {
        let bogus_reset = NOW * 1000;
        let fired = replay_ticks(Some(0.0), Some(bogus_reset), FIVE_H, 0, NOW, 1000);
        assert_eq!(
            fired, 0,
            "a reset millennia out is never inside the replayed span"
        );
    }

    /// A `resets_at` that is merely absurd rather than a unit-confusion
    /// artefact — no engine-side cap on how far ahead a stated reset may be
    /// (that cap, if any, is a different package's concern) — must not storm
    /// either: `window_start`'s own bound on `start` catches it regardless of
    /// why the value is wrong.
    #[test]
    fn a_far_future_resets_at_never_fires_let_alone_storms() {
        let hundred_years = 100 * 365 * 24 * 3600;
        let bogus_reset = NOW + hundred_years;
        let fired = replay_ticks(Some(0.0), Some(bogus_reset), FIVE_H, 0, NOW, 1000);
        assert_eq!(
            fired, 0,
            "a reset a century out is never inside the replayed span"
        );
    }

    /// A `pinged_at` from the future — reachable only by a hand-edited
    /// config.json, since nothing this app writes is ever ahead of its own
    /// clock — is read as "pinged just now", the same state a real ping
    /// firing this instant would leave, rather than compared as itself
    /// against an otherwise-due window.
    #[test]
    fn a_pinged_at_from_the_future_is_read_as_pinged_just_now() {
        assert!(
            !ping_due(Some(0.0), Some(NOW + 300), FIVE_H, 0, NOW + 10_000, NOW),
            "clamped to now rather than compared as a value already past the window's start"
        );
    }

    /// A Codex-shaped manifest: a `[ping]` and one primary window whose length
    /// comes out of the response, so there is none to be had when the provider
    /// reports nothing. Deliberately the only window it declares — the weekly
    /// row the tests put in a reading is one this manifest never mentions,
    /// which is the point: `ping_window` must find its answer in the manifest,
    /// not in whatever rows happen to have arrived.
    fn pingable_manifest() -> PluginManifest {
        let toml = r#"
            id         = "codex"
            name       = "Codex"
            menu_label = "Cx"
            order      = 10
            engine     = "http-api"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode  = "from_field"
            field = "limit_window_seconds"
            unit  = "seconds"
            [windows.source]
            used_percent_path = "used_percent"
            resets_at_path    = "reset_at"
            [http]
            [[http.request]]
            url = "https://example.com/usage"
            [ping]
            bin = "codex"
        "#;
        PluginManifest::from_str(toml).expect("valid pingable manifest")
    }

    fn reading_with(windows: Vec<Window>, error: Option<&str>) -> ProviderReading {
        ProviderReading {
            id: "codex".into(),
            name: "Codex".into(),
            short: "Cx".into(),
            tag: None,
            account: None,
            observation: None,
            windows,
            balances: Vec::new(),
            error: error.map(str::to_string),
            token_renewal: TokenRenewal::No,
            quota_status: None,
            in_menu_bar: true,
            bare_when_sole: false,
        }
    }

    fn shipped_antigravity() -> PluginManifest {
        PluginManifest::from_str(include_str!("../plugins/antigravity.toml"))
            .expect("the shipped Antigravity manifest is valid")
    }

    fn antigravity_window(key: &str, used: f64, in_secs: u64) -> Window {
        Window {
            key: key.to_string(),
            label: key.to_string(),
            role: Role::Extra,
            used_percent: Some(used),
            resets_at: Some(NOW + in_secs),
            period_minutes: Some(300),
        }
    }

    /// Antigravity pings both 5-hour windows, each with its own group's
    /// model, and only through `[[window_ping]]` — a build that predates
    /// that table must see no ping here at all (see the manifest's own
    /// comment), so a `[ping]` creeping back in is a regression this catches.
    #[test]
    fn the_shipped_antigravity_manifest_pings_both_five_hour_windows_and_nothing_else() {
        let m = shipped_antigravity();
        assert!(
            m.ping.is_none(),
            "an older build must find no `[ping]` here"
        );
        let targets: Vec<(&str, &str)> = m
            .window_ping
            .iter()
            .map(|wp| {
                (
                    wp.window.as_str(),
                    wp.args.last().map_or("", String::as_str),
                )
            })
            .collect();
        assert_eq!(
            targets,
            [
                ("gemini-5h", "gemini-3.8-flash-low"),
                ("3p-5h", "gpt-oss-120b-medium")
            ]
        );
        assert_eq!(
            ping_commands_label(&m),
            "agy -p hello --model gemini-3.8-flash-low; agy -p hello --model gpt-oss-120b-medium",
            "the one toggle runs both commands, so its label names both"
        );
    }

    /// Each `[[window_ping]]` reads its own window off the reading, by the
    /// key its declared id builds — not the primary one `ping_window` reads —
    /// and an unstarted Antigravity window (0%, reset one period out) is due
    /// for its ping while a running one is not.
    #[test]
    fn named_ping_window_reads_the_window_its_id_names() {
        let m = shipped_antigravity();
        let reading = reading_with(
            vec![
                antigravity_window("gemini-5h:", 4.0, 3 * 3600),
                antigravity_window("3p-5h:", 0.0, 5 * 3600),
            ],
            None,
        );
        let gemini = named_ping_window(&m, Some(&reading), "gemini-5h", None).unwrap();
        assert_eq!(gemini.used_percent, Some(4.0));
        let third_party = named_ping_window(&m, Some(&reading), "3p-5h", None).unwrap();
        assert_eq!(third_party.used_percent, Some(0.0));
        assert_eq!(third_party.resets_at, Some(NOW + 5 * 3600));

        let due =
            |w: &PingWindow| ping_due(w.used_percent, w.resets_at, w.period_minutes, 0, 0, NOW);
        assert!(
            due(&third_party),
            "the unstarted 3P window is owed its ping"
        );
        assert!(!due(&gemini), "the running Gemini window is left alone");
    }

    /// No figure is not a reason to ping: an errored reading, a window the
    /// manifest does not declare, and no reading at all each answer `None`,
    /// as `ping_window` does. A window the reading simply omits still has a
    /// length to project from — its declared `assumed` period.
    #[test]
    fn named_ping_window_answers_nothing_it_cannot_read() {
        let m = shipped_antigravity();
        let failed = reading_with(Vec::new(), Some("HTTP 503"));
        assert!(named_ping_window(&m, Some(&failed), "3p-5h", None).is_none());
        assert!(named_ping_window(&m, None, "3p-5h", None).is_none());
        let silent = reading_with(Vec::new(), None);
        assert!(named_ping_window(&m, Some(&silent), "no-such-window", None).is_none());
        let omitted = named_ping_window(&m, Some(&silent), "3p-5h", None).unwrap();
        assert_eq!(omitted.used_percent, None);
        assert_eq!(omitted.resets_at, None);
        assert_eq!(
            omitted.period_minutes,
            Some(300),
            "the declared `assumed` length"
        );
    }

    /// Antigravity omits an exhausted bucket from its proto3 response rather
    /// than reporting `remainingFraction: 0`, so `named_ping_window` returns an
    /// absent reading (`used_percent: None`, `resets_at: None`) with the
    /// manifest's `assumed` period. While the last stated reset in the
    /// seen-window registry is still in the future, `ping_due` must leave that
    /// exhausted window alone; once the boundary passes without a ping inside
    /// it, the ping becomes due.
    #[test]
    fn named_ping_window_does_not_ping_exhausted_vanished_gemini_window_before_reset() {
        let m = shipped_antigravity();
        let reading = reading_with(Vec::new(), None);
        let window = named_ping_window(&m, Some(&reading), "gemini-5h", None).unwrap();
        let future_reset = NOW + 3600;
        assert!(
            !ping_due(
                window.used_percent,
                window.resets_at,
                window.period_minutes,
                future_reset,
                0,
                NOW,
            ),
            "exhausted window still before its remembered reset must not ping"
        );
        assert!(
            ping_due(
                window.used_percent,
                window.resets_at,
                window.period_minutes,
                future_reset,
                0,
                future_reset,
            ),
            "once that remembered reset passes, the ping becomes due"
        );
    }

    /// The loop above `ping_due`, which its own tests cannot see: they are pure
    /// functions over scalars and would keep passing over a loop that never
    /// reaches them. Which is what nearly happened — the loop used to find its
    /// window by asking the *reading* for a Primary row, and told "we could not
    /// read this provider" from "this provider reports no 5-hour window right
    /// now" purely by whether a row had been emitted. Dropping unreported
    /// windows deletes that signal, so the question moved to the manifest.
    #[test]
    fn the_ping_still_has_a_window_when_the_provider_reports_none() {
        let m = pingable_manifest();
        let weekly = Window {
            key: String::new(),
            label: "WK".into(),
            role: Role::Secondary,
            used_percent: Some(69.0),
            resets_at: Some(NOW + 600),
            period_minutes: Some(10080),
        };

        // The case this whole feature exists for: Codex is empty, so it reports
        // no 5-hour window at all, and the panel shows only the weekly row.
        let empty = reading_with(vec![weekly.clone()], None);
        let target =
            ping_window(&m, Some(&empty), None).expect("an empty 5h window is still a window");
        assert_eq!(target.used_percent, None);
        assert_eq!(target.resets_at, None);
        assert_eq!(
            target.period_minutes, None,
            "no length to read out of a window not reported"
        );
        assert!(
            ping_due(
                target.used_percent,
                target.resets_at,
                target.period_minutes,
                NOW - 60,
                0,
                NOW
            ),
            "with a boundary remembered on disk, this is exactly the ping that was going missing"
        );

        // And the state that must *not* ping, which used to be told apart by
        // the same accident: a provider we could not read says nothing about
        // its quota, and a ping on that guess spends the user's own allowance.
        let unreadable = reading_with(Vec::new(), Some("session expired"));
        assert!(ping_window(&m, Some(&unreadable), None).is_none());

        // A reported window is passed through as itself.
        let five = Window {
            key: String::new(),
            label: "5H".into(),
            role: Role::Primary,
            used_percent: Some(4.0),
            resets_at: Some(NOW + 300),
            period_minutes: Some(300),
        };
        let live =
            ping_window(&m, Some(&reading_with(vec![five, weekly], None)), None).expect("reported");
        assert_eq!(live.used_percent, Some(4.0));
        assert_eq!(live.period_minutes, Some(300));

        // No reading at all, and a manifest that declares no 5-hour window:
        // neither is something to ping for.
        assert!(ping_window(&m, None, None).is_none());
        let mut weekly_only = pingable_manifest();
        weekly_only.windows[0].role = manifest::Role::Secondary;
        assert!(ping_window(&weekly_only, Some(&reading_with(Vec::new(), None)), None).is_none());
    }

    /// The regression `ping_window`'s `remembered_period_minutes` parameter
    /// exists for: a `from_field` primary window (Codex-shaped) that has gone
    /// quiet reports no length of its own, and without a remembered one
    /// `ping_due` fell back to `ASSUMED_WINDOW_SECS` — five hours — no matter
    /// how long the window it was silent about actually runs. An hourly
    /// window silent for sixty minutes is due; `ASSUMED_WINDOW_SECS` would
    /// have said not for another four.
    #[test]
    fn ping_window_uses_the_remembered_period_for_a_silent_from_field_window() {
        let m = pingable_manifest();
        let empty = reading_with(Vec::new(), None);

        let target =
            ping_window(&m, Some(&empty), Some(60)).expect("an empty 5h window is still a window");
        assert_eq!(
            target.period_minutes,
            Some(60),
            "the registry's remembered length stands in for the one nothing reported"
        );

        // A boundary confirmed 90 minutes ago and a ping sent 60 minutes ago:
        // one hourly window has rolled over since that ping, so an hourly
        // window is due; the five-hour assumption would still call this the
        // same window the 60-minutes-ago ping already covered.
        let anchor = NOW - 5400;
        let pinged_at = NOW - 3600;
        assert!(
            ping_due(
                target.used_percent,
                target.resets_at,
                target.period_minutes,
                anchor,
                pinged_at,
                NOW
            ),
            "an hourly window that rolled over since the last ping is due"
        );
        assert!(
            !ping_due(
                target.used_percent,
                target.resets_at,
                ping_window(&m, Some(&empty), None)
                    .expect("still a window without a remembered period")
                    .period_minutes,
                anchor,
                pinged_at,
                NOW
            ),
            "without the remembered period, the five-hour assumption says not yet"
        );
    }

    /// `menu_bar_title` (its inner `chunk_pair`) and `widget_rows` both check
    /// `error` explicitly and skip a reading that carries one, regardless of
    /// what windows it also carries. No engine today produces an error
    /// *and* windows in the same reading, so this fixture manufactures one
    /// anyway: the point is that the skip does not depend on the window list
    /// happening to be empty, in case a future reading is ever partly wrong
    /// and partly usable.
    #[test]
    fn an_errored_reading_is_skipped_by_the_menu_bar_and_the_widget() {
        let broken = ProviderReading {
            windows: vec![Window {
                key: String::new(),
                label: "5H".into(),
                role: Role::Primary,
                used_percent: Some(96.0),
                resets_at: None,
                period_minutes: None,
            }],
            error: Some("session expired".into()),
            ..reading_with(Vec::new(), None)
        };
        assert_eq!(
            menu_bar_title(std::slice::from_ref(&broken)),
            menu_bar_title(&[]),
            "an errored reading contributes no chunk to the title, windows or not"
        );
        assert!(
            widget_rows(NOW, std::slice::from_ref(&broken)).is_empty(),
            "an errored reading draws no widget row, windows or not"
        );
    }

    // ── the quota's own standing ────────────────────────────────────────

    fn blocked_quota() -> tickover::model::QuotaStatus {
        tickover::model::QuotaStatus {
            allowed: Some(false),
            limit_reached: Some(true),
            reached_type: Some("rate_limit_reached".to_string()),
        }
    }

    /// The defect the quota level was introduced for. Codex states `allowed`
    /// and `limit_reached` beside two *optional* window slots, so an account
    /// that is cut off with nothing running answers with a status and no
    /// window — and presence, correctly, draws no row for a window nobody
    /// reported. Before this, the panel said "no usage reported yet" to a user
    /// who was locked out.
    #[test]
    fn a_blocked_quota_with_no_windows_still_states_its_status() {
        let blocked = ProviderReading {
            quota_status: Some(blocked_quota()),
            ..reading_with(Vec::new(), None)
        };
        let data = provider_data_from_reading(
            &blocked,
            ModelRc::default(),
            ModelRc::default(),
            current_freshness(),
        );

        // Through `notice`, not `message`. Routing it through the message put
        // the refusal in the same faint grey as "no usage reported yet" and
        // "not installed" — so the one state the quota status exists to
        // surface arrived looking like the calmest thing on the panel, and a
        // user could not tell "the provider refused you" from "we could not
        // read it", which is exactly the distinction the quota status draws.
        assert!(
            data.notice.contains("limit reached"),
            "the refusal has to reach the screen in the colour of a refusal: {}",
            data.notice
        );
        assert!(
            data.notice.contains("rate_limit_reached"),
            "and in the provider's own words, so a vocabulary that grows on the server is visible"
        );
        assert_ne!(
            data.message, "no usage reported yet",
            "the friendly sentence is exactly the one that would hide this"
        );
    }

    #[test]
    fn provider_freshness_never_promotes_missing_or_old_figures_to_live() {
        let empty = reading_with(Vec::new(), None);
        let no_figures = provider_data_from_reading(
            &empty,
            ModelRc::default(),
            ModelRc::default(),
            current_freshness(),
        );
        assert!(!no_figures.live);
        assert!(!no_figures.stale);
        assert_eq!(no_figures.message, "No quota figures returned");
        assert_eq!(no_figures.freshness, "");

        let observed = reading_with(vec![win("5H", Role::Primary, 12.0, 600, 300)], None);
        let stale = provider_data_from_reading(
            &observed,
            ModelRc::default(),
            ModelRc::default(),
            ReadingFreshness::StaleKnown { age_secs: 61 },
        );
        assert!(!stale.live);
        assert!(stale.stale);
        assert_eq!(stale.freshness, "Stale · 1m");

        let unknown = provider_data_from_reading(
            &observed,
            ModelRc::default(),
            ModelRc::default(),
            ReadingFreshness::Unknown,
        );
        assert!(!unknown.live);
        assert!(
            !unknown.stale,
            "unknown is neutral, not a false stale alarm"
        );
        assert_eq!(unknown.freshness, "Age unavailable");
    }

    /// The other half of the same rule, kept here so it cannot live in one of
    /// two places: a provider we could not read has said nothing about its
    /// quota, and a status surviving from a previous tick would say it again.
    #[test]
    fn an_errored_reading_states_no_quota_status() {
        let mut broken = ProviderReading {
            quota_status: Some(blocked_quota()),
            ..reading_with(Vec::new(), None)
        };
        broken
            .windows
            .push(win("5H", Role::Primary, 96.0, 600, 300));

        broken.fail("session expired");

        assert_eq!(
            broken.quota_status, None,
            "the claim goes with the reading that could not be read"
        );
        assert!(
            broken.windows.is_empty(),
            "and so do the windows, which is the older half of it"
        );

        let data = provider_data_from_reading(
            &broken,
            ModelRc::default(),
            ModelRc::default(),
            current_freshness(),
        );
        assert_eq!(data.message, "session expired");
        assert_eq!(
            data.notice, "",
            "no refusal is drawn beside an error we invented nothing for"
        );
    }

    /// `error` is not this app's own text — a manifest's `reject-when`
    /// message, a keychain `service` name, or a `no_credentials_message` all
    /// reach it verbatim from the manifest that declared them, so the panel
    /// must never draw one raw.
    #[test]
    fn an_errored_readings_message_is_sanitized_before_it_reaches_the_panel() {
        let mut broken = reading_with(Vec::new(), None);
        broken.fail("no \u{202E}credentials\n found\u{200B}");

        let data = provider_data_from_reading(
            &broken,
            ModelRc::default(),
            ModelRc::default(),
            current_freshness(),
        );
        assert_eq!(
            data.message,
            tickover::plugin::sanitize_provider_text("no \u{202E}credentials\n found\u{200B}"),
        );
        assert!(
            !data.message.contains('\u{202E}')
                && !data.message.contains('\n')
                && !data.message.contains('\u{200B}'),
            "the sink, not just the sanitizer, is what this test holds to: {}",
            data.message
        );
    }

    /// The state that actually occurs, rather than the tidy one. A provider
    /// whose windows have been seen keeps hysteresis rows, so "blocked with no
    /// rows at all" is rare — the ordinary shape is a blocked quota *beside*
    /// rows, one of which may honestly be "not started".
    ///
    /// Both are drawn, and deliberately: the weekly allowance being exhausted
    /// and the five-hour window not having started are simultaneously true, and
    /// suppressing the row would hide a fact the provider did state. The notice
    /// says who refused; the rows say what each window is doing.
    #[test]
    fn a_blocked_quota_states_its_status_beside_the_rows_it_does_not_contradict() {
        let reading = ProviderReading {
            quota_status: Some(blocked_quota()),
            ..reading_with(vec![win("WK", Role::Secondary, 100.0, 3600, 10_080)], None)
        };
        let m = two_window_manifest();
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };
        let rows = window_rows(Some(&m), &reading, NOW, &seen_only("w0:", seen), &NO_PROJ);

        assert_eq!(
            labels(&rows),
            vec!["5-hour limit", "Weekly limit"],
            "the quiet window still gets its row"
        );
        assert!(rows[0].1.not_started, "and still says it has not started");

        let mut models: HashMap<String, WindowModel> = HashMap::new();
        let windows = reconcile_window_model(&mut models, "codex", rows);
        let data =
            provider_data_from_reading(&reading, windows, ModelRc::default(), current_freshness());

        assert_eq!(
            data.status,
            ProviderStatus::Rows,
            "there are rows, so the section draws them"
        );
        assert!(
            data.notice.contains("limit reached"),
            "with the refusal above them rather than instead of them: {}",
            data.notice
        );
    }

    /// A provider stating that nothing is wrong states it to us, not to the
    /// user: a line saying "all fine" on every account forever would train the
    /// eye to skip the place the real message appears in.
    #[test]
    fn a_quota_that_is_not_refused_draws_no_line_at_all() {
        let fine = ProviderReading {
            quota_status: Some(tickover::model::QuotaStatus {
                allowed: Some(true),
                limit_reached: Some(false),
                reached_type: None,
            }),
            ..reading_with(vec![win("5H", Role::Primary, 12.0, 600, 300)], None)
        };
        assert_eq!(
            provider_data_from_reading(
                &fine,
                ModelRc::default(),
                ModelRc::default(),
                current_freshness(),
            )
            .notice,
            ""
        );
    }

    // ── balance rows ─────────────────────────────────────────────────────

    fn one_balance_row(label: &str, amount_line: &str) -> ModelRc<BalanceData> {
        ModelRc::from(Rc::new(VecModel::from(vec![BalanceData {
            label: ss(label),
            amount_line: ss(amount_line),
            percent_line: ss(""),
            period_line: ss(""),
            notice: ss(""),
        }])))
    }

    /// The defect the balance level exists to fix a second time: Grok states
    /// only a balance and never a window, and the "nothing to draw" guard used
    /// to look at `windows` alone — which would have hidden a provider's only
    /// stated figure behind the same friendly sentence the quota status
    /// already fixed for a blocked quota with no window (see
    /// `a_blocked_quota_with_no_windows_still_states_its_status` above).
    #[test]
    fn a_balances_only_section_does_not_say_no_usage_reported_yet() {
        let reading = reading_with(Vec::new(), None);
        let balances = one_balance_row("Spend", "used 12.34 USD");

        let data =
            provider_data_from_reading(&reading, ModelRc::default(), balances, current_freshness());

        assert_eq!(
            data.status,
            ProviderStatus::Rows,
            "there is a balance row, so the section draws it"
        );
        assert_ne!(
            data.message, "no usage reported yet",
            "a stated balance with no window is still a stated account"
        );
    }

    /// `balance_rows` keys each row by `Balance.key`, never by its label —
    /// the label is a display string the manifest author may reword, and the
    /// reconciler (`reconcile_balance_model`) has to keep matching the same
    /// row across that. The key and the label are deliberately different here
    /// so a version keying on the wrong field would still pass every other
    /// balance test in this file (they all happen to give a row's key and
    /// label the same text) and only fail here.
    #[test]
    fn balance_rows_are_keyed_by_balance_key_not_by_the_label() {
        let b = tickover::model::Balance {
            key: "spend:".into(),
            label: "Monthly spend".into(),
            used: Some(tickover::model::BalanceAmount::Number {
                value: 1.0,
                unit: None,
            }),
            ..empty_balance("x")
        };
        let reading = ProviderReading {
            balances: vec![b],
            ..reading_with(Vec::new(), None)
        };

        let rows = balance_rows(&reading, NOW);

        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].0, "spend:",
            "the reconciler matches on Balance::key, never the label"
        );
    }

    /// The rule that must never leave Rust: a percentage is drawn only when
    /// the provider stated one, never computed from `used`/`cap` even when
    /// both are present and a ratio is trivial to produce. `used`/`cap` are a
    /// computable 25/100 on purpose — a naive `used / cap * 100`
    /// implementation would print "25% used" over what should be an empty
    /// `percent_line`, and this fixture is the one that would catch it.
    #[test]
    fn a_missing_stated_percent_is_never_computed_from_used_and_cap() {
        let b = tickover::model::Balance {
            key: "spend:".into(),
            label: "Spend".into(),
            used: Some(tickover::model::BalanceAmount::Number {
                value: 25.0,
                unit: None,
            }),
            cap: Some(tickover::model::BalanceAmount::Number {
                value: 100.0,
                unit: None,
            }),
            remaining: None,
            stated_percent: None,
            period_end: None,
            limit_reached: None,
            unlimited: false,
        };

        let data = balance_data(NOW, &b, false).expect("used/cap alone is still something to draw");

        assert_eq!(
            data.percent_line, "",
            "no percentage the provider did not send"
        );
        assert!(
            !data.amount_line.contains('%'),
            "and none hiding inside the amount line either"
        );
    }

    /// `BalanceAmount::Number`'s unit is unknown (Grok's is), so a fixed two
    /// decimals would be this app assuming a precision nobody stated — the
    /// same mistake `format_money_minor` is forbidden from making on the
    /// better-specified `Money` variant. A tiny remaining balance is the case
    /// that catches a hardcoded `{:.2}`: it would print `"0.00"` for a
    /// genuinely nonzero figure.
    #[test]
    fn a_bare_number_prints_at_its_own_precision_never_a_fixed_two_decimals() {
        let b = tickover::model::Balance {
            remaining: Some(tickover::model::BalanceAmount::Number {
                value: 0.001,
                unit: None,
            }),
            ..empty_balance("Credits")
        };
        let data = balance_data(NOW, &b, false).expect("remaining alone is something to draw");
        assert_eq!(
            data.amount_line, "remaining 0.001",
            "a fixed two decimals would round this nonzero figure down to 0.00"
        );
    }

    /// The shape Copilot ships: a ceiling and what is left of it, with no
    /// spent figure anywhere in the response. It draws as one line, the same
    /// way a spent-against-a-ceiling row does — the two are the same fact
    /// stated from opposite ends, and stacking one of them while pairing the
    /// other made the same shape read as two different kinds of row.
    ///
    /// What must never appear is the third figure: `cap − remaining` is a
    /// subtraction this app did not receive, exactly like the ratio the test
    /// above forbids.
    #[test]
    fn a_ceiling_with_what_is_left_of_it_draws_as_one_pair_and_invents_no_spent_figure() {
        let unit = |v: f64| tickover::model::BalanceAmount::Number {
            value: v,
            unit: Some("interactions".into()),
        };
        let b = tickover::model::Balance {
            cap: Some(unit(300.0)),
            remaining: Some(unit(271.6)),
            ..empty_balance("Premium")
        };

        let data = balance_data(NOW, &b, false).expect("a ceiling and a remainder are drawable");

        assert_eq!(
            data.amount_line,
            "remaining 271.6 interactions / cap 300 interactions"
        );
        assert!(
            !data.amount_line.contains("used"),
            "no spent figure was stated to draw"
        );
        assert_eq!(
            data.percent_line, "",
            "and no percentage, the provider's own being a remaining one"
        );

        // The ceiling in a different unit is not the same ceiling: the pair
        // comes apart rather than rendering a comparison nobody made — the
        // rule `pair_is_comparable` already holds for used/cap, asserted here
        // for the other half so both halves cannot drift.
        let mixed = tickover::model::Balance {
            cap: Some(tickover::model::BalanceAmount::Number {
                value: 300.0,
                unit: None,
            }),
            ..b.clone()
        };
        let split = balance_data(NOW, &mixed, false).expect("both figures are still drawable");
        assert_eq!(split.amount_line, "cap 300\nremaining 271.6 interactions");

        // The shape a free Copilot plan ships: both figures unitless, because
        // the row label already names what is counted. This case is easy to
        // misread as incomparable — two bare numbers with no unit look like
        // they have nothing to compare — so it is settled here directly:
        // `same_unit` matches two `Number`s by their `unit` field, and `None`
        // pairs with `None`, so the pair holds. The same reading is what has
        // always paired Grok's unitless used/cap row, asserted just below so
        // the two cannot drift apart.
        let bare = |v: f64| tickover::model::BalanceAmount::Number {
            value: v,
            unit: None,
        };
        let free = tickover::model::Balance {
            cap: Some(bare(50.0)),
            remaining: Some(bare(20.0)),
            ..empty_balance("Chat")
        };
        let free_line = balance_data(NOW, &free, false).expect("both figures are drawable");
        assert_eq!(free_line.amount_line, "remaining 20 / cap 50");

        let grok_shaped = tickover::model::Balance {
            used: Some(bare(4.0)),
            cap: Some(bare(25.0)),
            ..empty_balance("Pay-as-you-go")
        };
        let grok_line = balance_data(NOW, &grok_shaped, false).expect("both figures are drawable");
        assert_eq!(
            grok_line.amount_line, "used 4 / cap 25",
            "the unitless pair Grok has always shipped still draws as one line"
        );

        // And a balance that states all three keeps its used/cap pair, with
        // the remainder on its own line: pairing the ceiling twice would print
        // it twice.
        let all_three = tickover::model::Balance {
            used: Some(unit(28.4)),
            ..b.clone()
        };
        let full = balance_data(NOW, &all_three, false).expect("all three are drawable");
        assert_eq!(
            full.amount_line,
            "used 28.4 interactions / cap 300 interactions\nremaining 271.6 interactions"
        );
    }

    /// The panel side of `Balance::unlimited`: drawn as its own caption, and
    /// never as `0 / 0` — even when the manifest also read numeric fields
    /// that happen to resolve to zero (the shape `engine_http::build_balance`
    /// never actually produces, since it skips them for an unlimited bucket,
    /// but this function has no way to see that and must not depend on it).
    #[test]
    fn an_unlimited_balance_draws_as_a_caption_never_as_a_zeroed_pair() {
        let zero = tickover::model::BalanceAmount::Number {
            value: 0.0,
            unit: Some("interactions".into()),
        };
        let b = tickover::model::Balance {
            cap: Some(zero.clone()),
            remaining: Some(zero),
            unlimited: true,
            ..empty_balance("Premium")
        };

        let data = balance_data(NOW, &b, false).expect("unlimited is itself something to draw");

        assert_eq!(data.amount_line, "Unlimited");
        assert!(
            data.percent_line.is_empty(),
            "an unlimited bucket states no percentage of a ceiling it doesn't have"
        );
        for field in [
            &data.label,
            &data.amount_line,
            &data.percent_line,
            &data.period_line,
            &data.notice,
        ] {
            assert!(
                !field.contains('0'),
                "the zeroed cap/remaining a manifest might still resolve must never reach any \
                 line in the row: {field:?}"
            );
        }
    }

    fn empty_balance(label: &str) -> tickover::model::Balance {
        tickover::model::Balance {
            key: format!("{label}:"),
            label: label.into(),
            used: None,
            cap: None,
            remaining: None,
            stated_percent: None,
            period_end: None,
            limit_reached: None,
            unlimited: false,
        }
    }

    /// The two branches `a_comparable_pair_renders_as_one_line...` below never
    /// reaches: `exponent == 0` (the early return that must print no decimal
    /// point at all) and a negative `minor` (the sign path `unsigned_abs()`
    /// exists for, added specifically to dodge the `i64::MIN` panic
    /// `minor.abs()` would have). Worked out by hand, not just asserted: for
    /// `minor = -5, exponent = 2`, `sign = "-"`, `whole = 5 / 100 = 0`,
    /// `frac = 5`, so the join has to land as `"-0.05"` — a sign applied
    /// after the whole/fraction split instead of before it would produce
    /// `"0.-05"`, and nothing but this assertion would catch that.
    #[test]
    fn format_money_minor_handles_a_zero_exponent_and_a_negative_amount() {
        assert_eq!(
            format_money_minor(100, 0),
            "100",
            "no decimal point when the currency has no minor unit"
        );
        assert_eq!(format_money_minor(-100, 0), "-100");
        assert_eq!(
            format_money_minor(5, 2),
            "0.05",
            "the fractional part is zero-padded to the exponent"
        );
        assert_eq!(
            format_money_minor(-5, 2),
            "-0.05",
            "the sign belongs to the whole figure, not just the integer part"
        );
    }

    /// `used`/`cap` in the same currency and scale draw as one line; a cap in
    /// a different currency (or a different `exponent` at the same currency —
    /// `Balance::pair_is_comparable`'s own trap) draws as two. Also the money
    /// formatter's only exercise here: minor units at exponent 2 have to come
    /// out as a two-decimal figure, not `1234`.
    #[test]
    fn a_comparable_pair_renders_as_one_line_and_an_incomparable_one_as_two() {
        let usd = |m| tickover::model::BalanceAmount::Money {
            minor: m,
            currency: "USD".into(),
            exponent: 2,
        };
        let mut b = tickover::model::Balance {
            used: Some(usd(1234)),
            cap: Some(usd(10_000)),
            ..empty_balance("Spend")
        };
        let paired =
            balance_data(NOW, &b, false).expect("used and cap alone are something to draw");
        assert_eq!(paired.amount_line, "used 12.34 USD / cap 100.00 USD");

        b.cap = Some(tickover::model::BalanceAmount::Money {
            minor: 10_000,
            currency: "EUR".into(),
            exponent: 2,
        });
        let separate =
            balance_data(NOW, &b, false).expect("used and cap alone are something to draw");
        assert_eq!(
            separate.amount_line, "used 12.34 USD\ncap 100.00 EUR",
            "a currency mismatch must not be joined into one comparison"
        );

        // The same rule on the plain-number side, which is where a manifest
        // author can trip it: a `unit_label` on one figure and none on the
        // other. This is what makes `copilot.toml` declare the unit twice —
        // asserted here rather than left as a claim about that manifest, since
        // no test on the manifest itself could tell the two cases apart.
        let n = |v: f64, u: Option<&str>| tickover::model::BalanceAmount::Number {
            value: v,
            unit: u.map(str::to_string),
        };
        let mismatched = tickover::model::Balance {
            used: Some(n(25.0, Some("interactions"))),
            cap: Some(n(300.0, None)),
            ..empty_balance("Premium")
        };
        let split = balance_data(NOW, &mismatched, false).expect("used and cap are drawable");
        assert_eq!(
            split.amount_line, "used 25 interactions\ncap 300",
            "a unit on one side only is not a comparison, so the pair comes apart"
        );
    }

    /// `remaining` draws on its own line regardless of `used`/`cap`, and
    /// `period_end` draws as a countdown-to-date ahead of now but must not
    /// print a negative one once the boundary has passed — see
    /// `balance_period_line`'s own doc for why that would be a lie about a
    /// stale reading rather than a fact about the period.
    #[test]
    fn remaining_and_a_future_period_end_render_their_own_lines_but_a_past_one_never_counts_down() {
        let ahead = tickover::model::Balance {
            remaining: Some(tickover::model::BalanceAmount::Text("$5 left".into())),
            period_end: Some(NOW + 3 * 86_400),
            ..empty_balance("Credits")
        };
        let data = balance_data(NOW, &ahead, false).expect("remaining alone is something to draw");
        assert_eq!(data.amount_line, "remaining $5 left");
        assert!(
            data.period_line.starts_with("ends in 3d"),
            "{}",
            data.period_line
        );

        let behind = tickover::model::Balance {
            period_end: Some(NOW - 86_400),
            ..ahead
        };
        let stale =
            balance_data(NOW, &behind, false).expect("remaining alone is something to draw");
        assert!(
            stale.period_line.starts_with("period ended"),
            "a period end in the past must not print a negative countdown: {}",
            stale.period_line
        );
    }

    /// The corner the render-time dedup opens: a balance whose only stated
    /// field is `limit_reached` draws nothing once the quota level has
    /// already said the account is blocked — repeating it here would be a
    /// label beside empty space, exactly what `Balance::is_stated` exists to
    /// keep off the panel at parse time. Undeduped, it is the only channel
    /// the refusal can arrive through for a provider (Claude) that sends no
    /// `[status]` section at all.
    #[test]
    fn a_balance_whose_only_field_is_a_deduped_limit_reached_draws_no_row() {
        let b = tickover::model::Balance {
            limit_reached: Some(true),
            ..empty_balance("Spend")
        };

        assert!(
            balance_data(NOW, &b, true).is_none(),
            "the quota level already said the account is blocked; repeating it here would be a label over nothing"
        );
        let undeduped = balance_data(NOW, &b, false).expect("the only channel this refusal has");
        assert_eq!(undeduped.notice, "spending limit reached");
    }

    #[test]
    fn an_account_with_every_window_empty_still_gets_its_ping() {
        // The whole chain, because each link looked right on its own while the
        // path through them was broken. A Codex body with both windows empty
        // is a legitimate reading, not an error; a legitimate reading with no
        // primary row still yields a ping target; and with a boundary
        // remembered on disk the ping is due. Break any link — refuse the body,
        // or ask the reading instead of the manifest — and the auto-ping dies
        // silently in precisely the state it was built for.
        let m = pingable_manifest();
        let both_empty = reading_with(Vec::new(), None);

        let target = ping_window(&m, Some(&both_empty), None)
            .expect("an account with nothing running is still an account with a window");
        assert!(ping_due(
            target.used_percent,
            target.resets_at,
            target.period_minutes,
            NOW - 60,
            0,
            NOW
        ));
    }

    /// Codex reports nothing while empty, so our own ping is what makes it
    /// report a window again — and that window arrives rounded to 0% used.
    /// Without time-based de-duplication that reads as a second empty window.
    #[test]
    fn ping_due_does_not_ping_the_window_its_own_ping_just_started() {
        let boundary = NOW - 60; // the vanished window's start
        let pinged = NOW - 55; // we pinged just after it
        let reset = boundary + 5 * 3600; // the window Codex now reports
        assert!(
            !ping_due(Some(0.0), Some(reset), FIVE_H, boundary, pinged, NOW),
            "same window, differently named"
        );
        // And when the provider anchors the new window on the request that
        // started it, rather than on the old boundary, its start lands *after*
        // the moment we recorded the ping — spawning a process and waiting on a
        // model takes seconds. Without the grace below that reads as a second
        // empty window and pings again.
        let anchored_on_arrival = pinged + 3 + 5 * 3600;
        assert!(
            !ping_due(
                Some(0.0),
                Some(anchored_on_arrival),
                FIVE_H,
                boundary,
                pinged,
                NOW
            ),
            "the window our own ping started, anchored a few seconds later"
        );
    }

    /// A ping that fails to start a window leaves the provider silent, so the
    /// vanished-window boundary would stay frozen at a value already recorded
    /// as pinged. Projecting it forward a period at a time is what turns
    /// "never again" into "retry next window".
    #[test]
    fn ping_due_retries_a_period_later_when_the_provider_stays_silent() {
        let boundary = NOW - 5 * 3600;
        let pinged = boundary + 5; // that period's ping, which achieved nothing
        assert!(
            !ping_due(None, None, None, boundary, pinged, boundary + 4 * 3600),
            "still inside the period that was pinged"
        );
        assert!(
            ping_due(None, None, None, boundary, pinged, NOW),
            "a period later the boundary has moved on, so the ping is owed again"
        );
    }

    /// Antigravity's shape for a window nobody has started: 0% used and a
    /// reset exactly one period from *now*, moving forward with every
    /// reading. Read as stated, that window always "began just now", so a
    /// ping that did not start it (a retired `--model`, which `agy` refuses
    /// with exit 1) looked owed again the moment the ten-minute floor
    /// passed — a process every ten minutes for as long as the toggle
    /// stayed on. It must wait a period instead, the same retry a silent
    /// Codex window gets.
    #[test]
    fn ping_due_retries_a_floating_reset_a_period_later_not_every_floor() {
        let floating = |now: u64| Some(now + 5 * 3600);
        assert!(
            ping_due(Some(0.0), floating(NOW), FIVE_H, 0, 0, NOW),
            "never pinged: an unstarted window is owed its ping"
        );
        let pinged = NOW - 11 * 60; // a ping that started nothing
        assert!(
            !ping_due(Some(0.0), floating(NOW), FIVE_H, 0, pinged, NOW),
            "eleven minutes after a ping that achieved nothing"
        );
        let later = pinged + 5 * 3600;
        assert!(
            ping_due(Some(0.0), floating(later), FIVE_H, 0, pinged, later),
            "a period later the retry is owed"
        );
    }

    /// Even when the system clock is smaller than one full window period, a
    /// never-pinged floating reset (`pinged_at == 0`) must still fire rather
    /// than matching `now.saturating_sub(0) < period`.
    #[test]
    fn ping_due_fires_on_floating_reset_when_never_pinged_even_at_small_clock() {
        let now = 1_000;
        assert!(
            ping_due(Some(0.0), Some(now + 5 * 3600), FIVE_H, 0, 0, now),
            "pinged_at == 0 means never pinged, regardless of clock magnitude"
        );
    }

    // ── seen-window registry ──────────────────────────────────────────────

    /// A Codex-shaped manifest with both subscription windows and a per-model
    /// extra — the three-window shape `plugins/codex.toml` ships, and
    /// the one the hysteresis rules are about.
    fn two_window_manifest() -> PluginManifest {
        let toml = r#"
            id         = "codex"
            name       = "Codex"
            menu_label = "Cx"
            order      = 10
            engine     = "http-api"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode  = "from_field"
            field = "limit_window_seconds"
            unit  = "seconds"
            [windows.source]
            used_percent_path  = "used_percent"
            resets_at_path     = "reset_at"
            max_period_minutes = 720
            [[windows]]
            label = "WK"
            role  = "secondary"
            [windows.period]
            mode  = "from_field"
            field = "limit_window_seconds"
            unit  = "seconds"
            [windows.source]
            used_percent_path  = "used_percent"
            resets_at_path     = "reset_at"
            min_period_minutes = 721
            [[windows]]
            label = "GPT-5.3-Codex-Spark"
            role  = "extra"
            [windows.period]
            mode  = "from_field"
            field = "limit_window_seconds"
            unit  = "seconds"
            [windows.source]
            containers        = ["additional_rate_limits[limit_name=GPT-5.3-Codex-Spark].rate_limit.primary_window"]
            used_percent_path = "used_percent"
            resets_at_path    = "reset_at"
            [http]
            [[http.request]]
            url = "https://example.com/usage"
        "#;
        PluginManifest::from_str(toml).expect("valid two-window manifest")
    }

    /// A registry answer for one window key and nothing else — the shape
    /// [`window_rows`] takes so it can be tested without a config file.
    /// `two_window_manifest` declares no `id`s, so its entries key as
    /// `w0:` (primary), `w1:` (secondary), `w2:` (extra).
    fn seen_only(
        key: &str,
        seen: config::SeenWindow,
    ) -> impl Fn(&str) -> Option<config::SeenWindow> {
        let key = key.to_string();
        move |asked| (asked == key).then_some(seen)
    }

    /// The tests here predate the quota×history projection and exercise
    /// rows/hysteresis, not burn math — they all want "no projection".
    const NO_PROJ: &ProjectionFn<'static> = &|_, _| None;

    fn labels(rows: &[(String, WindowData)]) -> Vec<String> {
        rows.iter().map(|(_, w)| w.label.to_string()).collect()
    }

    /// The keys `window_rows` gave its rows, which is what the reconciler
    /// matches on — see `reconcile_window_model`.
    fn row_keys(rows: &[(String, WindowData)]) -> Vec<String> {
        rows.iter().map(|(key, _)| key.clone()).collect()
    }

    /// The feature itself: Codex stops reporting its 5-hour window while
    /// nothing has been spent in it, and the row it used to occupy stays —
    /// named as before, saying what is true about it.
    #[test]
    fn a_window_the_provider_has_gone_quiet_about_keeps_its_row() {
        let m = two_window_manifest();
        let weekly_only = reading_with(vec![win("WK", Role::Secondary, 69.0, 3600, 10_080)], None);
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };

        let rows = window_rows(
            Some(&m),
            &weekly_only,
            NOW,
            &seen_only("w0:", seen),
            &NO_PROJ,
        );

        assert_eq!(
            labels(&rows),
            vec!["5-hour limit", "Weekly limit"],
            "and in role order"
        );
        // The quiet row carries the same identity the window itself would, so
        // a window going silent and coming back is one row throughout rather
        // than a model rebuilt — and so two quiet rows are told apart. This
        // manifest declares no ids, so the entries fall back to their position.
        assert_eq!(row_keys(&rows), vec!["w0:", "w1:"]);
        let five_h = &rows[0].1;
        assert!(
            five_h.not_started,
            "the row says the window has not started"
        );
        assert_eq!(five_h.pct, 0.0);
        assert_eq!(
            five_h.reset_rel, "",
            "no countdown to a reset nobody stated"
        );
        assert_eq!(five_h.reset_at, "");
        assert!(
            !rows[1].1.not_started,
            "the window that did arrive is untouched"
        );
    }

    /// The row is bounded by two of the window's own periods, and the bound is
    /// in *seconds* — a missing minutes-to-seconds conversion would cut ten
    /// hours to ten minutes and fail the middle assertion.
    #[test]
    fn a_remembered_window_stops_being_drawn_after_two_of_its_own_periods() {
        let m = two_window_manifest();
        let nothing = reading_with(Vec::new(), None);
        let five_h = 300 * 60;
        let rows_at = |elapsed: u64| {
            let seen = config::SeenWindow {
                at: NOW - elapsed,
                period_minutes: Some(300),
            };
            window_rows(Some(&m), &nothing, NOW, &seen_only("w0:", seen), &NO_PROJ)
        };

        assert_eq!(
            labels(&rows_at(0)),
            vec!["5-hour limit"],
            "the moment it went quiet"
        );
        assert_eq!(
            labels(&rows_at(2 * five_h - 1)),
            vec!["5-hour limit"],
            "just inside the TTL"
        );
        assert!(
            rows_at(2 * five_h).is_empty(),
            "two periods on, this is a limit the plan may no longer have"
        );
        assert!(rows_at(30 * five_h).is_empty());
    }

    /// Two periods scales with the window; the confidence behind it does not.
    /// Without the ceiling an account that loses its weekly allowance is told
    /// "Weekly limit — not started" for a fortnight — but the ceiling must not
    /// cut inside the window the provider itself described, where an empty
    /// window explains the silence completely.
    #[test]
    fn a_long_windows_slack_is_capped_but_never_the_window_itself() {
        let week = 10_080 * 60;
        let m = two_window_manifest();
        let nothing = reading_with(Vec::new(), None);
        let rows_at = |elapsed: u64| {
            let seen = config::SeenWindow {
                at: NOW - elapsed,
                period_minutes: Some(10_080),
            };
            window_rows(Some(&m), &nothing, NOW, &seen_only("w1:", seen), &NO_PROJ)
        };

        assert_eq!(labels(&rows_at(0)), vec!["Weekly limit"]);
        assert_eq!(
            labels(&rows_at(week - 1)),
            vec!["Weekly limit"],
            "the whole window it is talking about, which has provably not ended"
        );
        assert!(
            rows_at(week).is_empty(),
            "and no slack on top of it, because three days is less"
        );
        assert_eq!(
            seen_window_ttl_secs(10_080),
            week,
            "one week, not two, and not three days"
        );
        assert_eq!(
            seen_window_ttl_secs(300),
            2 * 300 * 60,
            "the five-hour window — what the feature was written for — keeps both periods"
        );
        assert_eq!(
            seen_window_ttl_secs(36 * 60),
            2 * 36 * 3600,
            "the cap cannot bite below 36 hours"
        );
    }

    /// "Not started" is a claim about the window *after* the one we saw. While
    /// the window we saw is still running, the provider going quiet says
    /// nothing about it — and it may well have had usage in it.
    #[test]
    fn a_window_that_has_not_ended_yet_gets_no_not_started_row() {
        let m = two_window_manifest();
        let nothing = reading_with(Vec::new(), None);
        let seen = config::SeenWindow {
            at: NOW + 600,
            period_minutes: Some(300),
        };
        // Pinned against the real key generator: `seen_only` below only ever
        // answers `"w0:"`, so a `window_key` shape that moved would make
        // `window_rows` ask under a different string, get `None` back either
        // way, and pass the `is_empty()` below without the TTL logic under
        // test ever running.
        assert_eq!(tickover::plugin::window_key(&m.windows[0], 0), "w0:");
        assert!(window_rows(Some(&m), &nothing, NOW, &seen_only("w0:", seen), &NO_PROJ).is_empty());
    }

    #[cfg(feature = "history")]
    #[test]
    fn a_report_card_falls_back_to_the_weekly_window() {
        let weekly = win("WK", Role::Secondary, 82.0, 3 * 86400, 10_080);
        let both = reading_with(
            vec![weekly.clone(), win("5H", Role::Primary, 7.0, 3600, 300)],
            None,
        );
        assert_eq!(report_window(&both).unwrap().label, "5H");
        let only_weekly = reading_with(vec![weekly.clone()], None);
        assert_eq!(report_window(&only_weekly).unwrap().label, "WK");
        let mut no_figure = win("5H", Role::Primary, 7.0, 3600, 300);
        no_figure.used_percent = None;
        let empty_primary = reading_with(vec![no_figure, weekly], None);
        assert_eq!(report_window(&empty_primary).unwrap().label, "WK");
        assert!(report_window(&reading_with(Vec::new(), None)).is_none());
    }

    /// A reading we could not take is not evidence that a window is empty. The
    /// panel draws the error message instead of rows for such a reading, so
    /// this is unreachable from there today — it is asserted because the same
    /// rule is written into `seen_records`, and a rule kept in only one of two
    /// halves is exactly the kind of latent hole this test exists to close.
    #[test]
    fn an_errored_reading_gets_no_not_started_row_either() {
        let m = two_window_manifest();
        let broken = reading_with(Vec::new(), Some("session expired"));
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };
        // See `a_window_that_has_not_ended_yet_gets_no_not_started_row` for
        // why this pins the key `seen_only` below is keyed on.
        assert_eq!(tickover::plugin::window_key(&m.windows[0], 0), "w0:");
        assert!(window_rows(Some(&m), &broken, NOW, &seen_only("w0:", seen), &NO_PROJ).is_empty());
    }

    /// A window nobody ever saw is not a window we can say anything about —
    /// which is also the state of a fresh install, where the panel must look
    /// exactly as it did before this feature existed.
    #[test]
    fn a_window_never_seen_gets_no_row() {
        let m = two_window_manifest();
        let nothing = reading_with(Vec::new(), None);
        assert!(window_rows(Some(&m), &nothing, NOW, &|_| None, &NO_PROJ).is_empty());
    }

    /// Graceful degradation on the first launch after an upgrade: the
    /// pre-registry key carries a boundary but no length, and a row with no
    /// length has no TTL. Rather than invent one, there is no row until the
    /// provider states the window once — which is what it does the moment
    /// anything is spent, so this heals itself.
    #[test]
    fn a_remembered_window_with_no_remembered_length_gets_no_row() {
        let m = two_window_manifest();
        let nothing = reading_with(Vec::new(), None);
        // See `a_window_that_has_not_ended_yet_gets_no_not_started_row` for
        // why this pins the key `seen_only` below is keyed on.
        assert_eq!(tickover::plugin::window_key(&m.windows[0], 0), "w0:");
        let no_length = config::SeenWindow {
            at: NOW - 600,
            period_minutes: None,
        };
        assert!(window_rows(
            Some(&m),
            &nothing,
            NOW,
            &seen_only("w0:", no_length),
            &NO_PROJ
        )
        .is_empty());
        let zero_length = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(0),
        };
        assert!(window_rows(
            Some(&m),
            &nothing,
            NOW,
            &seen_only("w0:", zero_length),
            &NO_PROJ
        )
        .is_empty());
    }

    /// A window the provider *is* reporting is drawn from what it reported.
    /// The registry must never add a second row for the same role — one window
    /// twice, once with a number and once claiming it has not started.
    #[test]
    fn a_live_window_is_never_doubled_by_the_registry() {
        let m = two_window_manifest();
        let live = reading_with(vec![win("5H", Role::Primary, 12.0, 600, 300)], None);
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };

        let rows = window_rows(Some(&m), &live, NOW, &seen_only("w0:", seen), &NO_PROJ);
        assert_eq!(labels(&rows), vec!["5-hour limit"]);
        assert!(!rows[0].1.not_started);
        assert_eq!(rows[0].1.pct, 12.0);
    }

    /// Row order comes from [`role_rank`], not from the order the reading
    /// happens to list its windows in — which is whatever order the source
    /// manifest declared them, something nothing validates. Every shipped
    /// manifest declares primary → secondary → extra, but a third-party one
    /// is free to declare `extra` first, and the reading it produces would
    /// then report `extra` first too.
    #[test]
    fn live_rows_are_ordered_by_role_not_by_the_order_the_reading_reports_them_in() {
        let m = two_window_manifest();
        let scrambled = reading_with(
            vec![
                win("GPT-5.3-Codex-Spark", Role::Extra, 5.0, 900, 300),
                win("WK", Role::Secondary, 40.0, 604_800, 10_080),
                win("5H", Role::Primary, 12.0, 600, 300),
            ],
            None,
        );

        let rows = window_rows(Some(&m), &scrambled, NOW, &|_| None, &NO_PROJ);
        assert_eq!(
            labels(&rows),
            vec!["5-hour limit", "Weekly limit", "GPT-5.3-Codex-Spark"],
            "primary, then secondary, then extra, whatever order the reading listed them in"
        );
    }

    /// "Not started" is a claim about *usage*, so only a window the provider
    /// did not report at all may carry it. A window reported without a usable
    /// percentage draws no row (it has no figure to draw) — but it must not
    /// therefore be called empty, which would state as fact the very thing the
    /// response failed to say. Unreachable today, because both engines only
    /// build a window once a percentage resolves; reachable the moment a
    /// reading may be partly populated, whenever that becomes possible.
    #[test]
    fn a_window_reported_without_a_figure_is_still_reported() {
        let m = two_window_manifest();
        let figureless = reading_with(
            vec![Window {
                // The primary entry's own key — the window *is* being
                // reported, just with no figure, which is exactly why its
                // quiet row must not also appear.
                key: "w0:".to_string(),
                label: "5H".into(),
                role: Role::Primary,
                used_percent: None,
                resets_at: Some(NOW + 600),
                period_minutes: Some(300),
            }],
            None,
        );
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };

        let rows = window_rows(
            Some(&m),
            &figureless,
            NOW,
            &seen_only("w0:", seen),
            &NO_PROJ,
        );
        assert!(
            rows.is_empty(),
            "no row to draw, and no claim that the window is empty: {:?}",
            labels(&rows)
        );
    }

    /// An extra quota is never remembered (`seen_remembers_role`), and this
    /// proves the row builder agrees even when handed a registry that answers
    /// for every key: `plugins/codex.toml` promises that a model Codex
    /// withdraws simply stops being a row.
    #[test]
    fn an_extra_quota_never_gets_a_not_started_row() {
        let m = two_window_manifest();
        let nothing = reading_with(Vec::new(), None);
        // Answers for *every* key, the per-model one's included, and with its
        // own length each so a row filed under the wrong key is visible in
        // the caption rather than hidden behind an identical one.
        let seen = |key: &str| {
            Some(config::SeenWindow {
                at: NOW - 600,
                period_minutes: Some(match key {
                    "w0:" => 300,
                    "w1:" => 10_080,
                    _ => 1_440,
                }),
            })
        };

        let rows = window_rows(Some(&m), &nothing, NOW, &seen, &NO_PROJ);
        assert_eq!(
            labels(&rows),
            vec!["5-hour limit", "Weekly limit"],
            "both subscription windows, and nothing for the per-model one"
        );
        assert!(
            !seen_remembers_role(Role::Extra),
            "and the registry keeps no record of it"
        );
    }

    /// Two windows going quiet at once — Codex in the hours after a weekly
    /// reset. Each remembered row must land in its own place: inserting both at
    /// the position the *reading* implies puts them at the same index.
    #[test]
    fn two_remembered_windows_keep_their_order_around_a_live_one() {
        let m = two_window_manifest();
        let extra_only = reading_with(
            vec![Window {
                key: String::new(),
                label: "GPT-5.3-Codex-Spark".into(),
                role: Role::Extra,
                used_percent: Some(4.0),
                resets_at: Some(NOW + 600),
                period_minutes: Some(300),
            }],
            None,
        );
        let seen = |key: &str| match key {
            "w0:" => Some(config::SeenWindow {
                at: NOW - 600,
                period_minutes: Some(300),
            }),
            "w1:" => Some(config::SeenWindow {
                at: NOW - 600,
                period_minutes: Some(10_080),
            }),
            _ => None,
        };

        let rows = window_rows(Some(&m), &extra_only, NOW, &seen, &NO_PROJ);
        assert_eq!(
            labels(&rows),
            vec!["5-hour limit", "Weekly limit", "GPT-5.3-Codex-Spark"],
            "primary, secondary, then what is neither"
        );
        assert_eq!(
            rows.iter().map(|(_, w)| w.not_started).collect::<Vec<_>>(),
            vec![true, true, false]
        );
    }

    /// A reading whose manifest is not in the set gets what it always got: its
    /// own rows and nothing invented beside them.
    #[test]
    fn a_reading_with_no_manifest_still_draws_the_windows_it_carries() {
        let live = reading_with(vec![win("WK", Role::Secondary, 69.0, 3600, 10_080)], None);
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };
        let rows = window_rows(None, &live, NOW, &seen_only("w0:", seen), &NO_PROJ);
        assert_eq!(labels(&rows), vec!["Weekly limit"]);
    }

    /// **One registry, two readers.** The panel's row and the auto-ping's
    /// target are both worked out from the same remembered entry, so they can
    /// never disagree about whether the window was ever seen. They *do* reach
    /// different conclusions once it is stale — see `SEEN_WINDOW_TTL_PERIODS`
    /// for why that is the point rather than a leak.
    #[test]
    fn the_panel_row_and_the_ping_target_come_from_the_same_remembered_window() {
        let m = two_window_manifest();
        let empty = reading_with(Vec::new(), None);
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };

        let rows = window_rows(Some(&m), &empty, NOW, &seen_only("w0:", seen), &NO_PROJ);
        assert!(
            rows.iter()
                .any(|(_, w)| w.label == "5-hour limit" && w.not_started),
            "the panel draws it"
        );

        let target = ping_window(&pingable_manifest(), Some(&empty), seen.period_minutes)
            .expect("a window to ping for");
        assert!(
            ping_due(
                target.used_percent,
                target.resets_at,
                target.period_minutes,
                seen.at,
                0,
                NOW
            ),
            "and the ping owes it a request — from the same `at`"
        );
    }

    /// The loop that fills the registry, which the pure rules below cannot see.
    #[test]
    fn seen_records_takes_every_subscription_window_of_every_reading() {
        let plugins = vec![two_window_manifest(), claude_like_two_surface_manifest()];
        let readings = vec![
            reading_with(
                vec![
                    win("5H", Role::Primary, 3.0, 600, 300),
                    win("WK", Role::Secondary, 69.0, 3600, 10_080),
                    Window {
                        key: String::new(),
                        label: "GPT-5.3-Codex-Spark".into(),
                        role: Role::Extra,
                        used_percent: Some(4.0),
                        resets_at: Some(NOW + 600),
                        period_minutes: Some(300),
                    },
                ],
                None,
            ),
            claude_surface_reading("desktop"),
        ];

        let out = seen_records(&plugins, &readings);
        assert_eq!(
            out.iter().map(|r| (r.manifest.id.as_str(), r.reading_id.as_str(), r.role)).collect::<Vec<_>>(),
            vec![
                ("codex", "codex", Role::Primary),
                ("codex", "codex", Role::Secondary),
                ("claude", "claude-desktop", Role::Primary),
            ],
            "both subscription windows, never the extra, and a second surface under its own reading id"
        );
        assert_eq!(
            out[0].seen,
            config::SeenWindow {
                at: NOW + 600,
                period_minutes: Some(300)
            },
            "the length is remembered beside the boundary — the response it came in stops arriving"
        );
    }

    /// The write loop, which the pure rules above cannot see: an unchanged
    /// reading must cost no write, or the tick rewrites `config.json` once a
    /// second forever.
    #[test]
    fn a_window_the_registry_already_knows_is_not_written_again() {
        let plugins = vec![two_window_manifest()];
        let readings = vec![reading_with(
            vec![win("5H", Role::Primary, 3.0, 600, 300)],
            None,
        )];
        let stated = config::SeenWindow {
            at: NOW + 600,
            period_minutes: Some(300),
        };

        let knows_nothing = seen_writes(seen_records(&plugins, &readings), |_, _, _| None, NOW);
        assert_eq!(
            knows_nothing.iter().map(|w| w.seen).collect::<Vec<_>>(),
            vec![stated],
            "a boundary nothing has recorded yet is written"
        );

        let knows_it = seen_writes(
            seen_records(&plugins, &readings),
            |_, _, _| Some(stated),
            NOW,
        );
        assert!(knows_it.is_empty(), "and the same one again is not");

        let knows_it_without_a_length = seen_writes(
            seen_records(&plugins, &readings),
            |_, _, _| {
                Some(config::SeenWindow {
                    at: stated.at,
                    period_minutes: None,
                })
            },
            NOW,
        );
        assert_eq!(
            knows_it_without_a_length
                .iter()
                .map(|w| w.seen)
                .collect::<Vec<_>>(),
            vec![stated],
            "but a length it was missing is worth the one write"
        );
    }

    /// One window can be restated twice inside a single tick (a provider may
    /// say the same thing twice). Each record is compared against what is on
    /// disk, which the earlier records of the same tick have not reached — so
    /// without folding them, the *last* would win rather than the newest, and
    /// an older boundary could overwrite a newer one inside a single tick.
    #[test]
    fn two_windows_of_one_role_produce_one_write_and_the_newest_boundary_wins() {
        let plugins = vec![two_window_manifest()];
        // Same declared key (`w1:`): the two reports are one window, restated.
        let newer = win("WK", Role::Secondary, 69.0, 7200, 10_080);
        let older = win("WK", Role::Secondary, 12.0, 600, 10_080);
        let reading = |windows: Vec<Window>| vec![reading_with(windows, None)];

        let out = seen_writes(
            seen_records(&plugins, &reading(vec![newer.clone(), older.clone()])),
            |_, _, _| None,
            NOW,
        );
        assert_eq!(
            out.iter().map(|w| w.seen.at).collect::<Vec<_>>(),
            vec![NOW + 7200],
            "one write, and the newer boundary survives the older one that followed it"
        );

        let out = seen_writes(
            seen_records(&plugins, &reading(vec![older, newer])),
            |_, _, _| None,
            NOW,
        );
        assert_eq!(
            out.iter().map(|w| w.seen.at).collect::<Vec<_>>(),
            vec![NOW + 7200],
            "and the same however they are ordered"
        );
    }

    /// `record_seen_windows` is the only writer of the registry on the
    /// one-second tick, and the ping loop right after it reads the same
    /// window back through the map this returns rather than asking
    /// `config.json` again — so the map has to hold exactly what actually
    /// landed on disk, not merely what this call *decided* to write.
    #[test]
    fn record_seen_windows_returns_exactly_what_it_wrote_to_disk() {
        let id = format!("rs-seen-{}", std::process::id());
        let plugins = vec![stub_manifest(&id, 10)];
        let readings = vec![stub_reading(&id)];

        let written = record_seen_windows(&plugins, &readings, NOW);

        let expected = config::SeenWindow {
            at: NOW + 100,
            period_minutes: Some(300),
        };
        assert_eq!(
            written.get(&(id.clone(), id.clone(), "w0:".to_string())),
            Some(&expected),
            "the map carries the window this call just recorded"
        );
        assert_eq!(
            config::plugin_seen_window_for(&id, &id, "w0:"),
            Some(expected),
            "and it matches what actually landed on disk"
        );

        // A second call with the same reading writes nothing new — the
        // window has not moved — and the map it returns reflects that: empty,
        // not last tick's entry repeated.
        let written_again = record_seen_windows(&plugins, &readings, NOW);
        assert!(
            written_again.is_empty(),
            "an unchanged window is not written, so it is not in the map either"
        );
    }

    /// A provider we could not read has told us nothing about its quota, so it
    /// must move no boundary. Today an errored reading carries no windows at
    /// all; if that ever changes, this is the check that keeps the loop
    /// honest when it does.
    #[test]
    fn seen_records_ignores_a_reading_that_carries_an_error() {
        let plugins = vec![two_window_manifest()];
        let broken = ProviderReading {
            windows: vec![win("5H", Role::Primary, 3.0, 600, 300)],
            balances: Vec::new(),
            error: Some("session expired".into()),
            ..reading_with(Vec::new(), None)
        };
        assert!(seen_records(&plugins, std::slice::from_ref(&broken)).is_empty());
    }

    /// A window without a stated reset is not a boundary — there is nothing to
    /// remember about it.
    #[test]
    fn seen_records_skips_a_window_with_no_reset_time() {
        let plugins = vec![two_window_manifest()];
        let r = reading_with(vec![empty_window("5H", Role::Primary)], None);
        assert!(seen_records(&plugins, std::slice::from_ref(&r)).is_empty());
    }

    /// `resets_at: 0` from a provider is not a boundary either — reading it
    /// back would filter it to `None` (`config::plugin_seen_window_for`), so a
    /// record built from it would never once compare equal to what a later
    /// read returns and the write loop would repeat every tick forever without
    /// ever remembering anything.
    #[test]
    fn seen_records_skips_a_window_with_a_zero_reset_time() {
        let plugins = vec![two_window_manifest()];
        let zero = Window {
            key: "w0:".to_string(),
            label: "5H".into(),
            role: Role::Primary,
            used_percent: Some(3.0),
            resets_at: Some(0),
            period_minutes: Some(300),
        };
        let r = reading_with(vec![zero], None);
        assert!(seen_records(&plugins, std::slice::from_ref(&r)).is_empty());
    }

    /// The other half of the zero filter: `period_minutes: Some(0)` reads
    /// back as `None` on the way out of the registry exactly as `at: 0`
    /// does (`config::plugin_seen_window_for` filters both with `.filter(|m|
    /// *m > 0)`), so a record that carried `Some(0)` through would merge
    /// unequal to what a later read returns, and `config.json` would rewrite
    /// every tick the same way it does when `at` goes unfiltered. Stated as
    /// `Some(0)` rather than left absent on purpose, so the manifest's own
    /// declared length is *not* what ends up recorded either — the provider did say
    /// something about this window's length, just nothing usable, and that
    /// is different from never having said anything at all.
    #[test]
    fn seen_records_treats_a_zero_stated_period_as_no_period() {
        let assumed = stub_manifest("codex", 10); // period.mode = "assumed", 300
        let zero_period = reading_with(
            vec![Window {
                key: "w0:".to_string(),
                label: "5H".into(),
                role: Role::Primary,
                used_percent: Some(3.0),
                resets_at: Some(NOW + 600),
                period_minutes: Some(0),
            }],
            None,
        );

        let out = seen_records(
            std::slice::from_ref(&assumed),
            std::slice::from_ref(&zero_period),
        );
        assert_eq!(
            out.len(),
            1,
            "the window still has a real reset — only its stated length is thrown out"
        );
        assert_eq!(
            out[0].seen.period_minutes, None,
            "a stated zero must not read back as a zero-length window, \
             and must not be replaced by the manifest's own declared length either"
        );
    }

    /// When the reading states no length, the manifest's own fixed one is the
    /// fallback — and for a manifest that reads its length out of the response
    /// there is nothing to fall back to, which is why the length is remembered
    /// at all.
    #[test]
    fn seen_records_falls_back_to_a_length_the_manifest_fixes() {
        let assumed = stub_manifest("codex", 10); // period.mode = "assumed", 300
        let from_field = two_window_manifest(); // period.mode = "from_field"
        let no_length = reading_with(
            vec![Window {
                // Both manifests declare their primary as the first entry —
                // `w0:` is the key an engine would have built for it.
                key: "w0:".to_string(),
                label: "5H".into(),
                role: Role::Primary,
                used_percent: Some(3.0),
                resets_at: Some(NOW + 600),
                period_minutes: None,
            }],
            None,
        );

        let assumed = [assumed];
        let from_field = [from_field];
        let out = seen_records(&assumed, std::slice::from_ref(&no_length));
        assert_eq!(
            out[0].seen.period_minutes,
            Some(300),
            "the manifest fixes this window's length"
        );

        let out = seen_records(&from_field, std::slice::from_ref(&no_length));
        assert_eq!(
            out[0].seen.period_minutes, None,
            "and this one has none to give"
        );
    }

    /// Forwards only, or a stale reading would move the boundary back onto a
    /// window the auto-ping has already dealt with and it would be pinged
    /// twice.
    #[test]
    fn seen_merge_moves_the_boundary_forward_and_never_back() {
        let stored = config::SeenWindow {
            at: NOW,
            period_minutes: Some(300),
        };
        let newer = config::SeenWindow {
            at: NOW + 1,
            ..stored
        };
        assert_eq!(
            seen_merge(None, stored, NOW),
            Some(stored),
            "nothing remembered yet"
        );
        assert_eq!(seen_merge(Some(stored), newer, NOW), Some(newer));
        assert_eq!(
            seen_merge(
                Some(stored),
                config::SeenWindow {
                    at: NOW - 1,
                    ..stored
                },
                NOW
            ),
            None,
            "a stale reading"
        );
        assert_eq!(
            seen_merge(Some(stored), stored, NOW),
            None,
            "the same window again costs no write"
        );
    }

    /// A response that carries the reset but not the length is not evidence
    /// that the window has no length. Letting it clear the stored one would
    /// switch the panel's hysteresis off — it needs a length for its TTL —
    /// for as long as the provider kept omitting it, which for the provider
    /// this exists for is *while the window is empty*: exactly when the row is
    /// wanted.
    #[test]
    fn seen_merge_never_unlearns_a_window_length() {
        let stored = config::SeenWindow {
            at: NOW,
            period_minutes: Some(300),
        };

        assert_eq!(
            seen_merge(
                Some(stored),
                config::SeenWindow {
                    at: NOW + 5 * 3600,
                    period_minutes: None
                },
                NOW
            ),
            Some(config::SeenWindow {
                at: NOW + 5 * 3600,
                period_minutes: Some(300)
            }),
            "a newer window inherits the length rather than dropping it"
        );
        assert_eq!(
            seen_merge(
                Some(stored),
                config::SeenWindow {
                    at: NOW,
                    period_minutes: None
                },
                NOW
            ),
            None,
            "and the same window with nothing new costs no write"
        );
        assert_eq!(
            seen_merge(
                Some(config::SeenWindow {
                    at: NOW,
                    period_minutes: None
                }),
                config::SeenWindow {
                    at: NOW,
                    period_minutes: Some(300)
                },
                NOW
            ),
            Some(stored),
            "but a length arriving for the window already remembered is worth the write"
        );
        assert_eq!(
            seen_merge(
                Some(stored),
                config::SeenWindow {
                    at: NOW + 1,
                    period_minutes: Some(600)
                },
                NOW
            ),
            Some(config::SeenWindow {
                at: NOW + 1,
                period_minutes: Some(600)
            }),
            "a length the provider actually states still replaces the old one"
        );
    }

    /// The shape that used to poison the registry for good — one
    /// implausible `resets_at` (milliseconds instead of seconds, or a
    /// manifest arithmetic bug), recorded once, then defended forever by the
    /// forward-only rule against every honest reading that came after it,
    /// since none of them could ever be "newer" than a fake reset years out.
    #[test]
    fn seen_merge_refuses_an_implausible_new_reset() {
        let five_hour = Some(300u64); // period_minutes, minutes
        let implausible = NOW + 400 * 24 * 3600; // over a year out
        assert_eq!(
            seen_merge(
                None,
                config::SeenWindow {
                    at: implausible,
                    period_minutes: five_hour
                },
                NOW
            ),
            None,
            "nothing remembered yet is no excuse to remember something absurd"
        );
        assert_eq!(
            seen_merge(
                Some(config::SeenWindow {
                    at: NOW,
                    period_minutes: five_hour
                }),
                config::SeenWindow {
                    at: implausible,
                    period_minutes: five_hour
                },
                NOW
            ),
            None,
            "an honest stored value is not overwritten by a bogus one either"
        );
    }

    /// The other half of that: once an implausible value has already been
    /// recorded — by a build before this rule existed, or by a bug this rule
    /// does not yet cover — the very next honest reading has to be able to
    /// replace it, even though "honest" here means *smaller* than what is
    /// stored, which the ordinary forward-only rule would refuse.
    #[test]
    fn seen_merge_lets_a_smaller_honest_value_recover_from_an_implausible_stored_one() {
        let five_hour = Some(300u64);
        let poisoned = config::SeenWindow {
            at: NOW + 1000 * 24 * 3600,
            period_minutes: five_hour,
        };
        let honest = config::SeenWindow {
            at: NOW + 3600,
            period_minutes: five_hour,
        };
        assert_eq!(
            seen_merge(Some(poisoned), honest, NOW),
            Some(honest),
            "a plausible reading recovers the registry from one that was not"
        );
        // And once recovered, the ordinary forward-only rule is back in
        // force: a second honest reading no older than the first still wins,
        // but nothing moves the boundary backward from here.
        assert_eq!(
            seen_merge(Some(honest), config::SeenWindow { at: NOW, ..honest }, NOW),
            None,
            "recovered once, the registry is not still forgiving of a stale one"
        );
    }

    /// The 8-day ceiling stands in for "two periods" when no period has ever
    /// been stated for this window — there is nothing else to judge it by.
    #[test]
    fn seen_merge_falls_back_to_an_eight_day_ceiling_without_a_known_period() {
        assert_eq!(
            seen_merge(
                None,
                config::SeenWindow {
                    at: NOW + 30 * 24 * 3600,
                    period_minutes: None
                },
                NOW
            ),
            None,
            "thirty days out with no period stated is past the fallback ceiling"
        );
        let within = config::SeenWindow {
            at: NOW + 7 * 24 * 3600,
            period_minutes: None,
        };
        assert_eq!(
            seen_merge(None, within, NOW),
            Some(within),
            "seven days out is inside it — Codex's own weekly window is this long"
        );
    }

    /// The pre-registry key, which is all an install upgrading into the
    /// registry has. Without it the first launch after an update forgets the
    /// boundary of a window that has already vanished — and a provider
    /// reporting nothing never reminds us of it again.
    #[test]
    fn the_pre_registry_key_answers_for_the_one_window_it_was_about() {
        let legacy = 1_700_000_000;
        assert_eq!(
            seen_window_from(None, || legacy, || true),
            Some(config::SeenWindow {
                at: legacy,
                period_minutes: None
            }),
            "read, with no length invented for it"
        );
        assert_eq!(
            seen_window_from(None, || legacy, || false),
            None,
            "and only for that window"
        );
        assert_eq!(
            seen_window_from(None, || 0, || true),
            None,
            "an install that never had one"
        );

        let entry = config::SeenWindow {
            at: legacy + 5 * 3600,
            period_minutes: Some(300),
        };
        assert_eq!(
            seen_window_from(Some(entry), || legacy, || true),
            Some(entry),
            "once the registry has an entry, the old key is not consulted again"
        );
    }

    // ── window model reconciliation ───────────────────────────────────────

    /// The reconciler updates rows in place when their count is unchanged, and
    /// hysteresis makes that the *normal* path — the row count stops changing
    /// as a window empties, so a window flipping between reported and not is
    /// now a row rewritten rather than a model replaced. Every field has to be
    /// rewritten with it, or the row keeps the caption, bar and countdown of
    /// the window it no longer is.
    #[test]
    fn reconcile_rewrites_every_field_of_a_row_that_flips_to_not_started() {
        let mut models: HashMap<String, WindowModel> = HashMap::new();
        let m = two_window_manifest();
        let seen = config::SeenWindow {
            at: NOW - 600,
            period_minutes: Some(300),
        };

        let live = reading_with(vec![win("5H", Role::Primary, 42.0, 600, 300)], None);
        let before = window_rows(Some(&m), &live, NOW, &|_| None, &NO_PROJ);
        let model = reconcile_window_model(&mut models, "codex", before);
        let was = model.row_data(0).expect("one row");
        assert!(!was.not_started);
        assert_ne!(was.reset_rel, "");
        let inner_before = Rc::as_ptr(&models.get("codex").expect("model stored").model);

        let gone = reading_with(Vec::new(), None);
        let after = window_rows(Some(&m), &gone, NOW, &seen_only("w0:", seen), &NO_PROJ);
        let model = reconcile_window_model(&mut models, "codex", after);
        assert_eq!(
            model.row_count(),
            1,
            "the key sequence is unchanged: one row before and after"
        );
        // The count alone does not tell in-place from rebuilt — a rebuild
        // that happened to land on the same length would pass it too. The
        // `Rc` pointer does: only the in-place branch of
        // `reconcile_window_model` returns the same allocation the previous
        // call stored.
        let inner_after = Rc::as_ptr(&models.get("codex").expect("model stored").model);
        assert_eq!(
            inner_before, inner_after,
            "the in-place path is the one under test"
        );

        let now_row = model.row_data(0).expect("still one row");
        assert!(now_row.not_started, "the flag");
        assert_eq!(now_row.pct, 0.0, "the bar's figure");
        assert_eq!(now_row.reset_rel, "", "the countdown");
        assert_eq!(now_row.reset_at, "", "the clock");
        assert_eq!(
            now_row.tooltip, "",
            "and the tooltip that described the old window"
        );
        assert_eq!(now_row.label, "5-hour limit", "named the same either way");
    }

    /// The reason the reconciler matches on identity rather than on how many
    /// rows there are.
    ///
    /// Equal counts is not the same question. The set of rows is variable, so
    /// one window can appear in the same tick another vanishes — the count is
    /// unchanged, every later index shifts by one, and each row is then
    /// overwritten in place with a different window's figures under the caption
    /// it already had. A deterministic sort does not help: it makes the order
    /// predictable, not the indices stable.
    ///
    /// Built from rows directly rather than through a manifest, because the
    /// point is what the reconciler does with two row *lists* — the identities
    /// have to differ while the count does not, which is exactly the shape a
    /// manifest with hysteresis would produce as one model quota replaces
    /// another.
    #[test]
    fn reconcile_rebuilds_when_the_row_identities_change_under_an_unchanged_count() {
        let mut models: HashMap<String, WindowModel> = HashMap::new();
        let row = |key: &str, label: &str, pct: f32| {
            (
                key.to_string(),
                WindowData {
                    label: ss(label),
                    pct,
                    not_started: false,
                    reset_rel: ss(""),
                    reset_rel_kind: ResetRelKind::Unknown,
                    reset_at: ss(""),
                    tooltip: ss(""),
                    proj_pct: 0.0,
                    proj_tone: 1,
                    burn_line: ss(""),
                },
            )
        };

        let first = reconcile_window_model(&mut models, "codex", vec![row("a:", "Alpha", 10.0)]);
        assert_eq!(first.row_data(0).expect("a row").label, "Alpha");

        // Same count, different window. Reused in place, "Alpha" would keep its
        // caption over Beta's number.
        let second = reconcile_window_model(&mut models, "codex", vec![row("b:", "Beta", 90.0)]);
        let drawn = second.row_data(0).expect("a row");
        assert_eq!(
            drawn.label, "Beta",
            "the caption belongs to the window whose figure is shown"
        );
        assert_eq!(drawn.pct, 90.0);

        // And the in-place path is still taken when the identities *do* match,
        // which is what keeps the bar's animation and tooltip alive across the
        // one-second tick. Compared by the `Rc` the map holds, since that
        // identity is precisely what the Slint repeater keys off.
        let kept = Rc::as_ptr(&models.get("codex").expect("stored").model);
        let same_again =
            reconcile_window_model(&mut models, "codex", vec![row("b:", "Beta", 91.0)]);
        assert_eq!(
            kept,
            Rc::as_ptr(&models.get("codex").expect("stored").model),
            "an unchanged identity has to reuse the model, or every tick re-creates the rows"
        );
        assert_eq!(
            same_again.row_data(0).expect("a row").pct,
            91.0,
            "and still updates it"
        );
    }

    // ── balance model reconciliation ────────────────────────────────────────

    /// [`reconcile_balance_model`]'s own version of the check above: a row is
    /// reused in place — surviving as the same `Rc` the Slint repeater keys
    /// off — only when the key *sequence* is unchanged, and rebuilt the
    /// moment it isn't, even though the row count stays the same. A balance
    /// row carries no percentage bar to animate, but it is exactly as liable
    /// to have one window's identity overwritten in place with another
    /// window's figures under its old caption if the reconciler only counted.
    #[test]
    fn reconcile_balance_model_reuses_rows_by_key_and_rebuilds_when_they_change() {
        let mut models: HashMap<String, BalanceModel> = HashMap::new();
        let row = |key: &str, label: &str, amount: &str| {
            (
                key.to_string(),
                BalanceData {
                    label: ss(label),
                    amount_line: ss(amount),
                    percent_line: ss(""),
                    period_line: ss(""),
                    notice: ss(""),
                },
            )
        };

        let first =
            reconcile_balance_model(&mut models, "grok", vec![row("a:", "Spend", "used 1 USD")]);
        assert_eq!(first.row_data(0).expect("a row").label, "Spend");

        // Same count, a different balance under it: reused in place, "Spend"
        // would keep its caption over Credits' figure.
        let second = reconcile_balance_model(
            &mut models,
            "grok",
            vec![row("b:", "Credits", "used 2 USD")],
        );
        let drawn = second.row_data(0).expect("a row");
        assert_eq!(
            drawn.label, "Credits",
            "the caption belongs to the balance whose figure is shown"
        );
        assert_eq!(drawn.amount_line, "used 2 USD");

        // And the in-place path is taken when the key *is* unchanged, which is
        // what keeps the row from being torn down and rebuilt every tick.
        let kept = Rc::as_ptr(&models.get("grok").expect("stored").model);
        let same_again = reconcile_balance_model(
            &mut models,
            "grok",
            vec![row("b:", "Credits", "used 3 USD")],
        );
        assert_eq!(
            kept,
            Rc::as_ptr(&models.get("grok").expect("stored").model),
            "an unchanged key has to reuse the model, or every tick re-creates the row"
        );
        assert_eq!(
            same_again.row_data(0).expect("a row").amount_line,
            "used 3 USD",
            "and still updates it"
        );
    }

    // ── hung fetch ────────────────────────────────────────────────────────

    /// A fetch that hangs used to mark its plugin in-flight for the life of
    /// the process: no panic, no error, just a row that stopped changing and
    /// was never polled again. Past `FETCH_PATIENCE` this app now says so —
    /// `Admission::Stalled`, not `Replace`: a thread cannot be killed, so
    /// a "replacement" only ever ran *beside* the original, doubling a
    /// log-file engine's own walk every `FETCH_PATIENCE` for as long as it
    /// stayed stuck. `spawn_plugin_fetch` treats `Stalled` exactly like
    /// `Wait` — see the test below for that half.
    #[test]
    fn admit_fetch_waits_on_a_live_fetch_and_calls_out_a_hung_one() {
        let patience = Duration::from_secs(600);
        assert_eq!(
            admit_fetch(None, patience),
            Admission::Start,
            "nothing in flight"
        );
        assert_eq!(
            admit_fetch(Some(Duration::from_secs(3)), patience),
            Admission::Wait,
            "a fetch that is simply still working must not be doubled"
        );
        assert_eq!(
            admit_fetch(Some(patience), patience),
            Admission::Stalled,
            "at the limit, worth saying so"
        );
        assert_eq!(
            admit_fetch(Some(Duration::from_secs(4 * 3600)), patience),
            Admission::Stalled,
            "and long past it — still never a second thread"
        );
    }

    /// The same stall, at the level `admit_fetch`'s own test cannot see: past
    /// `FETCH_PATIENCE`, `spawn_plugin_fetch` must not insert a fresh
    /// `InFlight` (which would let a second background thread start), must
    /// log the stall exactly once no matter how many ticks find it still
    /// stalled, and must leave the original fetch's `generation` untouched —
    /// so whenever it does eventually answer, its result still lands.
    #[test]
    fn spawn_plugin_fetch_never_starts_a_second_thread_for_a_stalled_one() {
        let m = stub_manifest("stalled", 10);
        let fetching: Fetching = Rc::new(RefCell::new(HashMap::new()));
        let original_generation = 42;
        let started = Instant::now();
        fetching.borrow_mut().insert(
            m.id.clone(),
            InFlight {
                generation: original_generation,
                started,
                stall_logged: false,
            },
        );
        // Built by adding to `started`, never by subtracting from
        // `Instant::now()` — see `spawn_plugin_fetch`'s own doc for why: a
        // fresh process with well under `FETCH_PATIENCE` of uptime would
        // panic on that subtraction, where adding to an instant already on
        // the clock never can.
        let now = started + FETCH_PATIENCE + Duration::from_secs(1);
        let (tx, _rx) = mpsc::channel();
        let _ = diag::take_recorded();

        spawn_plugin_fetch(&m, vec![], BTreeMap::new(), &tx, &fetching, now);

        let after_first = fetching
            .borrow()
            .get(&m.id)
            .copied()
            .expect("still tracked");
        assert_eq!(
            after_first.generation, original_generation,
            "the original fetch is still the one being waited on"
        );
        assert!(
            after_first.stall_logged,
            "the stall is now marked, so a second tick will not log it again"
        );
        let first_log = diag::take_recorded();
        assert!(
            first_log
                .iter()
                .any(|l| l.contains("stalled") && l.contains("not starting another")),
            "expected the stall logged once: {first_log:?}"
        );

        // A second tick, still stalled: no second line, no new generation.
        spawn_plugin_fetch(&m, vec![], BTreeMap::new(), &tx, &fetching, now);
        let after_second = fetching
            .borrow()
            .get(&m.id)
            .copied()
            .expect("still tracked");
        assert_eq!(after_second.generation, original_generation);
        assert!(
            diag::take_recorded().is_empty(),
            "the second tick must not log the same stall again"
        );
    }

    /// The abandoned fetch may still come back. Its result must not clear the
    /// in-flight mark of the fetch that replaced it — that would leave the
    /// live one unaccounted for — nor overwrite a newer reading with an older.
    #[test]
    fn result_is_current_only_for_the_fetch_being_waited_on() {
        let in_flight = InFlight {
            generation: 7,
            started: Instant::now(),
            stall_logged: false,
        };
        assert!(
            result_is_current(Some(in_flight), 7),
            "the one we are waiting on"
        );
        assert!(
            !result_is_current(Some(in_flight), 6),
            "the abandoned one, back late"
        );
        assert!(
            !result_is_current(None, 7),
            "nothing in flight: the plugin was removed or reset while this ran"
        );
    }

    /// A real child process for the `run_with_deadline` cases below. `sh` is
    /// present on every platform this test module runs on (the tests are
    /// `cfg(unix)`, since a Windows shell would need a different script).
    /// `process_group(0)` mirrors what `spawn_hello` sets on the real ping
    /// command — without it,
    /// `run_with_deadline_kills_a_command_that_outlives_it_and_its_grandchild`
    /// below would prove nothing about `kill_process_tree` reaching a
    /// grandchild, since there would be no group for it to join.
    #[cfg(unix)]
    fn sh(script: &str) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("/bin/sh")
    }

    #[cfg(unix)]
    #[test]
    fn keep_alive_pushes_a_successful_spawn_and_ignores_a_failed_one() {
        let helpers: SpawnedHelpers = Rc::new(RefCell::new(Vec::new()));
        keep_alive(&helpers, Ok(sh("exit 0")));
        assert_eq!(
            helpers.borrow().len(),
            1,
            "a successful spawn is kept for a later tick to reap"
        );

        keep_alive(
            &helpers,
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such helper",
            )),
        );
        assert_eq!(
            helpers.borrow().len(),
            1,
            "a spawn that failed has nothing to keep"
        );

        // Cleanup: reap the one real child this test spawned.
        let _ = helpers.borrow_mut().remove(0).wait();
    }

    /// The scenario `reap_spawned_helpers` exists for: `Child::drop` does
    /// not `wait()`, so a helper this app spawned and never otherwise checks
    /// on again would sit as a zombie for the rest of the run without this.
    #[cfg(unix)]
    #[test]
    fn reap_spawned_helpers_drops_a_child_once_it_has_exited() {
        let helpers: SpawnedHelpers = Rc::new(RefCell::new(vec![sh("exit 0")]));

        let deadline = Instant::now() + Duration::from_secs(5);
        while !helpers.borrow().is_empty() && Instant::now() < deadline {
            reap_spawned_helpers(&helpers);
            if !helpers.borrow().is_empty() {
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        assert!(
            helpers.borrow().is_empty(),
            "an exited helper is dropped (and its exit status reaped) once try_wait sees it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reap_spawned_helpers_keeps_a_child_that_has_not_exited_yet() {
        let helpers: SpawnedHelpers = Rc::new(RefCell::new(vec![sh("sleep 5")]));

        reap_spawned_helpers(&helpers);
        assert_eq!(
            helpers.borrow().len(),
            1,
            "a child still running must not be dropped — there would be nothing left to reap it"
        );

        // Cleanup: kill and reap it directly rather than waiting out the sleep.
        let mut still_running = helpers.borrow_mut().remove(0);
        let _ = still_running.kill();
        let _ = still_running.wait();
    }

    /// A `Read` that answers exactly the way an interrupted syscall would:
    /// `Err(Interrupted)` once, then the real bytes, then EOF. Standing in
    /// for a real pipe, which cannot be made to return `EINTR` on demand.
    struct InterruptOnceThenData {
        interrupted_yet: bool,
        data: &'static [u8],
        pos: usize,
    }
    impl std::io::Read for InterruptOnceThenData {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted_yet {
                self.interrupted_yet = true;
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
            }
            let remaining = &self.data[self.pos..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    /// An `Err` from a read must not end the drain when it is
    /// `Interrupted` — `EINTR` mid-read on an otherwise perfectly fine pipe
    /// must be retried, not mistaken for the pipe's own end and lose every
    /// byte still to come.
    #[test]
    fn drain_capped_retries_after_an_interrupted_read_instead_of_stopping() {
        let source = InterruptOnceThenData {
            interrupted_yet: false,
            data: b"hello",
            pos: 0,
        };
        let sink = std::sync::Mutex::new(Vec::new());
        drain_capped(source, &sink, 4096);
        assert_eq!(
            *sink.lock().unwrap(),
            b"hello",
            "the interrupted read must not be mistaken for EOF"
        );
    }

    /// The other half of `drain_capped`'s own contract: past `cap` bytes,
    /// only the **tail** survives — the head is what a failing command says
    /// least about why, and `PING_STDERR_MAX` exists to bound memory, not to
    /// pick an arbitrary prefix to keep.
    #[test]
    fn drain_capped_keeps_only_the_tail_past_cap() {
        let sink = std::sync::Mutex::new(Vec::new());
        drain_capped(&b"abcdefghij"[..], &sink, 4);
        assert_eq!(*sink.lock().unwrap(), b"ghij");
    }

    #[cfg(unix)]
    #[test]
    fn run_with_deadline_reports_a_command_that_ends_on_its_own() {
        let (outcome, raw) =
            run_with_deadline(sh("echo trouble >&2; exit 3"), Duration::from_secs(30));
        match outcome {
            RunOutcome::Exited(status) => assert_eq!(status.code(), Some(3)),
            other => panic!("expected a plain exit, got {other:?}"),
        }
        assert_eq!(
            quotable(&raw),
            "trouble",
            "its own stderr is what gets quoted"
        );
    }

    /// The whole point of the deadline: a command that would otherwise hold a
    /// thread and a process for as long as this app lives is killed, and the
    /// kill is what gets reported.
    #[cfg(unix)]
    #[test]
    fn run_with_deadline_kills_a_command_that_outlives_it() {
        let started = Instant::now();
        let (outcome, _) = run_with_deadline(sh("sleep 30"), Duration::from_millis(300));
        assert!(matches!(outcome, RunOutcome::Killed), "got {outcome:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "returned promptly, not after the sleep"
        );
    }

    /// A plain `child.kill()` only ever reaches `/bin/sh` itself — the
    /// `sleep` it backgrounds and waits on lives in the same process group
    /// `sh()` sets up above, and outlives the deadline right along with its
    /// parent unless the whole group is killed. Proven directly rather than
    /// inferred from the parent's own exit: the grandchild's pid is recorded
    /// to a file before the shell blocks on `wait`, then polled after the
    /// deadline fires until `kill(pid, 0)` reports it gone.
    #[cfg(unix)]
    #[test]
    fn run_with_deadline_kills_a_command_that_outlives_it_and_its_grandchild() {
        let pidfile = std::env::temp_dir().join(format!(
            "tickover-test-grandchild-pid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let script = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let (outcome, _) = run_with_deadline(sh(&script), Duration::from_millis(300));
        assert!(matches!(outcome, RunOutcome::Killed), "got {outcome:?}");

        let grandchild_pid: libc::pid_t = std::fs::read_to_string(&pidfile)
            .expect("the script had time to record its background pid before the deadline")
            .trim()
            .parse()
            .expect("a plain pid number");
        std::fs::remove_file(&pidfile).ok();

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            // Signal 0 sends nothing; it only reports whether the pid is
            // still ours to signal. A momentarily-still-alive zombie,
            // waiting on its now-dead parent to be reaped by init, is why
            // this polls rather than checking once.
            let alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
            if !alive {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the grandchild ({grandchild_pid}) outlived the group kill"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The wiring the drain-thread-spawn-failure branch relies on: a real
    /// `Builder::spawn` failure cannot be forced on demand to prove
    /// `kill_process_tree(&mut child)` actually runs there, so this drives
    /// the exact function that branch calls against a real child instead —
    /// `kill(pid, 0)` polled until it reports the process gone, once
    /// reaped, the same technique the grandchild test just above uses for
    /// the process-group half of the same function.
    #[cfg(unix)]
    #[test]
    fn kill_process_tree_actually_kills_a_real_child() {
        let mut child = sh("sleep 30");
        let pid = child.id() as libc::pid_t;

        kill_process_tree(&mut child);
        let _ = child.wait(); // reap it — a killed-not-reaped pid is still "alive" to signal 0

        let deadline = Instant::now() + Duration::from_secs(5);
        while unsafe { libc::kill(pid, 0) } == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(
            unsafe { libc::kill(pid, 0) },
            0,
            "the child must be gone once kill_process_tree has run and been reaped"
        );
    }

    /// A command that writes more than we keep must still run to completion:
    /// closing the pipe early would kill it, turning "warned a lot" into a
    /// failed ping. And what survives is the **tail** — a CLI that fails says
    /// why last.
    #[cfg(unix)]
    #[test]
    fn run_with_deadline_keeps_the_tail_of_a_chatty_command_without_killing_it() {
        let script = format!(
            "i=0; while [ $i -lt {} ]; do echo 0123456789012345678901234567890123456789 >&2; i=$((i+1)); done; echo THE-LAST-WORD >&2",
            PING_STDERR_MAX / 10
        );
        let (outcome, raw) = run_with_deadline(sh(&script), Duration::from_secs(30));
        match outcome {
            RunOutcome::Exited(status) => {
                assert!(status.success(), "finished on its own, not killed by us")
            }
            other => panic!("expected a clean exit, got {other:?}"),
        }
        assert!(raw.len() <= PING_STDERR_MAX, "bounded to what we keep");
        assert!(
            quotable(&raw).ends_with("THE-LAST-WORD"),
            "the tail survives, not the head"
        );
    }

    /// Not merely unequal to `$HOME` — not a *descendant* of it either.
    /// The old shared `ping-workdir` sat right beside `config.json`, several
    /// levels under `$HOME` but never equal to it, so an `assert_ne!` here
    /// passed on that design too and proved nothing about the walk-up-parents
    /// prompt-injection surface `ping_cwd` exists to close. `expect`, not
    /// `if let Some`, on `home_dir()`: a test environment with no resolvable
    /// home is the one case this property can't even be asked about, and
    /// silently skipping the assertion is how the same mistake happens twice.
    ///
    /// Goes through [`ping_cwd_from`] with a temp-dir parent for both
    /// attempts, not [`ping_cwd`] itself: that function's *fallback* parent
    /// is `seed::plugins_dir()`, under the real `$HOME` on this machine, and
    /// calling it directly would only avoid reaching that branch for as long
    /// as the OS temp directory keeps accepting the primary attempt.
    #[test]
    fn ping_cwd_is_never_the_home_directory() {
        let parent = std::env::temp_dir();
        let cwd = ping_cwd_from(&parent, &parent).expect("a writable parent always succeeds");
        assert!(cwd.exists(), "the returned directory must already exist");
        let home = dirs::home_dir().expect("a test environment has a resolvable home directory");
        assert!(
            !cwd.starts_with(&home),
            "the ping's cwd must never be $HOME or a descendant of it: {} is under {}",
            cwd.display(),
            home.display()
        );
        std::fs::remove_dir_all(&cwd).ok();
    }

    /// A directory created for one run must not still be there for the
    /// next one — two calls get two different, both-freshly-created paths,
    /// never the same reused directory an earlier run (or something else
    /// entirely) could have left a file in.
    #[test]
    fn ping_cwd_creates_a_distinct_directory_on_every_call() {
        let parent = std::env::temp_dir();
        let first = ping_cwd_from(&parent, &parent).expect("first call creates a directory");
        let second = ping_cwd_from(&parent, &parent).expect("second call creates a directory");
        assert_ne!(
            first, second,
            "reusing one directory across runs is the gap a fresh one per run closes"
        );
        assert!(first.exists() && second.exists());
        std::fs::remove_dir_all(&first).ok();
        std::fs::remove_dir_all(&second).ok();
    }

    /// `0o700` from the moment the directory exists, not applied
    /// afterwards — there is no window in which anything else running as this
    /// user could have read it at a looser mode.
    #[test]
    #[cfg(unix)]
    fn ping_cwd_creates_the_directory_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let parent = std::env::temp_dir();
        let cwd = ping_cwd_from(&parent, &parent).expect("a directory is created");
        let mode = std::fs::metadata(&cwd).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "got mode {mode:o}");
        std::fs::remove_dir_all(&cwd).ok();
    }

    /// The branch neither test above ever reaches: a primary parent that
    /// cannot be created into (here, a *file* standing where a directory
    /// would go — `create_ping_workdir`'s `DirBuilder::create` fails on
    /// that the same way it would on a permission-denied real temp dir)
    /// falls back to the second parent, itself still a temp directory, never
    /// `seed::plugins_dir()`.
    #[test]
    fn ping_cwd_falls_back_when_the_primary_parent_cannot_be_created_into() {
        let unwritable_parent = std::env::temp_dir().join(format!(
            "tickover-ping-cwd-unwritable-parent-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::write(&unwritable_parent, b"a file, not a directory")
            .expect("create the file standing in the primary parent's way");
        let fallback_parent = std::env::temp_dir();

        let cwd = ping_cwd_from(&unwritable_parent, &fallback_parent)
            .expect("the fallback parent still succeeds");
        assert!(
            cwd.starts_with(&fallback_parent),
            "must have fallen back, not somehow created under the unwritable parent: {}",
            cwd.display()
        );

        std::fs::remove_file(&unwritable_parent).ok();
        std::fs::remove_dir_all(&cwd).ok();
    }

    /// `DirBuilder::create` without `.recursive(true)` refuses a path that
    /// already exists — `mkdir`'s own `O_EXCL` semantics — rather than
    /// quietly succeeding on it without touching its mode or contents.
    /// `create_dir_all` does the opposite: it reports success on an existing
    /// directory and applies nothing, so a name reused by mistake would hand
    /// back somewhere another run — or anything else on the system — had
    /// already had a chance to write into, contradicting `ping_cwd`'s own
    /// "nobody else has had a chance to put anything into" promise.
    #[test]
    fn create_ping_workdir_refuses_a_path_that_already_exists() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-ping-workdir-preexisting-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("set up a directory that is already there");

        let err = create_ping_workdir(&dir)
            .expect_err("a leaf that already exists must be refused, not silently accepted");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The one thing `create_dir_all` was still needed for: a parent that
    /// does not exist yet (the first ping this process ever runs, before the
    /// OS temp directory has seen `tickover-ping-…` before). Only the parent
    /// gets that treatment now — the leaf itself is still refused if it is
    /// already there, covered by the sibling test above.
    #[test]
    fn create_ping_workdir_creates_a_missing_parent() {
        let parent = std::env::temp_dir().join(format!(
            "tickover-ping-workdir-missing-parent-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let dir = parent.join("leaf");
        assert!(!parent.exists(), "the parent must not already exist");

        create_ping_workdir(&dir).expect("the missing parent is created along the way");
        assert!(dir.exists());

        std::fs::remove_dir_all(&parent).ok();
    }

    /// A removal that fails must be logged, not silently dropped — a `let _
    /// =` here would read, by omission, as a claim that the working
    /// directory always goes away with the run. On Windows that claim is
    /// false whenever a grandchild the deadline's kill never reached still
    /// has it as its own current directory; a path that was never created at
    /// all stands in for "removal fails" without needing a live grandchild
    /// process to prove it.
    #[test]
    fn cleanup_ping_workdir_logs_a_removal_that_fails() {
        let dir = std::env::temp_dir().join(format!(
            "tickover-ping-workdir-cleanup-failure-{}-{}",
            std::process::id(),
            now_unix()
        ));
        assert!(!dir.exists(), "must not already exist — that's the failure");
        let _ = diag::take_recorded();

        cleanup_ping_workdir(&dir);

        let recorded = diag::take_recorded();
        assert!(
            recorded
                .iter()
                .any(|l| l.contains("could not remove") && l.contains(&dir.display().to_string())),
            "a failed removal must be reported, not silently dropped: {recorded:?}"
        );
    }

    /// The quoted stderr of a failed ping is cut by characters, because a
    /// lossy decode is *longer* than the bytes it read — one invalid byte
    /// becomes a three-byte `U+FFFD` — so a byte-indexed cut can land inside a
    /// character and panic. In the thread whose only job is reporting a
    /// failure, that would swallow the very report.
    #[test]
    fn quotable_cuts_by_characters_and_never_panics() {
        // Every byte invalid: 2000 of them decode to 2000 replacement chars,
        // 6000 bytes, with a byte-index cut landing mid-character.
        let invalid = vec![0xffu8; PING_STDERR_MAX + 500];
        let quoted = quotable(&invalid);
        assert_eq!(
            quoted.chars().count(),
            PING_STDERR_MAX,
            "cut at the character limit"
        );
        assert!(
            quoted.len() > PING_STDERR_MAX,
            "and those characters are multi-byte"
        );

        assert_eq!(quotable(b"  spaced  "), "spaced", "trimmed");
        assert_eq!(quotable(b""), "", "nothing to quote");
        assert_eq!(
            quotable("многобайтные символы".as_bytes()),
            "многобайтные символы"
        );
    }

    /// A fetch thread that panics still sends its empty result — `Drop` runs
    /// during unwinding same as on any other exit path — but that used to be
    /// the only trace of it: the plugin's rows just went quiet, with nothing
    /// in the log to say why. `std::thread::panicking()` inside `drop` is
    /// true exactly when this is running as part of an unwind, never on the
    /// ordinary "finished, sent, dropped" path, so the line only appears when
    /// it means something.
    ///
    /// This proves the guard's behavior under unwinding, which is what a
    /// `cargo test` binary always uses and, since this crate does not set
    /// `panic = "abort"`, what the shipped binary uses too — see
    /// [`FetchGuard`]'s own doc for why that guarantee is worth stating.
    #[test]
    fn fetch_guard_logs_when_dropped_mid_panic() {
        diag::take_recorded();
        let (tx, rx) = mpsc::channel();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = FetchGuard {
                id: "acme".to_string(),
                generation: 7,
                tx: Some(tx),
            };
            panic!("simulated fetch panic");
        }));
        assert!(unwound.is_err(), "the panic must still propagate out");

        let (id, generation, readings) = rx
            .recv()
            .expect("the guard sends on drop even while unwinding");
        assert_eq!(id, "acme");
        assert_eq!(generation, 7);
        assert!(
            readings.is_empty(),
            "a panicked fetch has nothing to report"
        );

        let lines = diag::take_recorded();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("acme") && l.contains("panicked")),
            "expected a panic diagnostic naming the plugin, got {lines:?}"
        );
    }

    /// The happy path: `finish` sends the real message and, being a
    /// by-value method, consumes the guard on the way out — so there is no
    /// `self` left for `drop` to find `tx` still `Some` on, and no way for
    /// the panic-only message below to double up behind a normal reply.
    #[test]
    fn registry_check_guard_finish_sends_the_given_message_once() {
        let (tx, rx) = mpsc::channel();
        let guard = RegistryCheckGuard { tx: Some(tx) };
        guard.finish(RegistryCheckMsg::Malformed);

        assert!(
            matches!(rx.recv(), Ok(RegistryCheckMsg::Malformed)),
            "the message `finish` was given is what arrives"
        );
        assert!(
            rx.try_recv().is_err(),
            "exactly one message — nothing left over from a drop"
        );
    }

    /// Same shape as `fetch_guard_logs_when_dropped_mid_panic`: a
    /// "Check updates" worker that panics before reaching `finish` must
    /// still clear `registry_checking` (via the message this sends
    /// [`apply_registry_check`]), or every later click would be refused for
    /// good — see [`RegistryCheckGuard`]'s own doc.
    #[test]
    fn registry_check_guard_reports_unreachable_when_dropped_mid_panic() {
        diag::take_recorded();
        let (tx, rx) = mpsc::channel();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = RegistryCheckGuard { tx: Some(tx) };
            panic!("simulated check-updates panic");
        }));
        assert!(unwound.is_err(), "the panic must still propagate out");

        assert!(
            matches!(
                rx.recv()
                    .expect("the guard sends on drop even while unwinding"),
                RegistryCheckMsg::NetworkError
            ),
            "a panicked worker is reported the same as an unreachable registry"
        );

        let lines = diag::take_recorded();
        assert!(
            lines.iter().any(|l| l.contains("panicked")),
            "expected a panic diagnostic, got {lines:?}"
        );
    }

    /// A ping that finds its CLI must also be able to *start* it: several of
    /// these CLIs are wrapper scripts whose shebang needs an interpreter from
    /// the same install dirs (`~/.npm-global/bin/codex` is `codex.js`, needing
    /// `node`). Under launchd's minimal PATH that run failed silently. The
    /// install dirs go **last**, so they add places to look without letting a
    /// user-writable directory shadow the system tools the CLI shells out to.
    #[test]
    fn cli_path_env_appends_the_install_dirs_after_the_inherited_path() {
        let _env_guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let joined = cli_path_env().expect("no install dir contains a path separator");
        let path: Vec<std::path::PathBuf> = std::env::split_paths(&joined).collect();
        let dirs = cli_dirs();
        assert_eq!(
            path[path.len() - dirs.len()..],
            dirs[..],
            "install dirs come last, in order"
        );
        assert!(
            path.len() > dirs.len(),
            "the inherited PATH is appended to, never replaced"
        );
    }

    #[test]
    fn find_bin_in_matches_an_extensionless_file_on_every_platform() {
        let dir = temp_plugins_dir("find-bin-plain");
        let bin = dir.join("codex");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        make_executable(&bin);
        let found = find_bin_in(std::slice::from_ref(&dir), "codex");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(found, Some(bin));
    }

    /// On unix, `is_file()` alone is not "this is the CLI": a regular,
    /// non-executable file (a stray README, a config a package manager left
    /// beside the real binary) satisfies it exactly as well as the binary
    /// does, and sitting in an earlier directory would shadow the real
    /// install rather than be skipped over the way this proves it now is.
    #[test]
    #[cfg(unix)]
    fn find_bin_in_skips_a_non_executable_file_for_an_executable_one_further_down() {
        let shadowing = temp_plugins_dir("find-bin-non-executable");
        let real = temp_plugins_dir("find-bin-real-executable");
        std::fs::write(shadowing.join("codex"), "not a binary, just a file").unwrap();
        let bin = real.join("codex");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        make_executable(&bin);

        let found = find_bin_in(&[shadowing.clone(), real.clone()], "codex");

        std::fs::remove_dir_all(&shadowing).ok();
        std::fs::remove_dir_all(&real).ok();
        assert_eq!(
            found,
            Some(bin),
            "the non-executable file in the earlier directory must not win"
        );
    }

    #[cfg(unix)]
    fn make_executable(path: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod the test binary executable");
    }
    #[cfg(not(unix))]
    fn make_executable(_path: &std::path::Path) {}

    /// An empty or relative `PATH` entry means "the current directory" —
    /// never where the auto-ping should go looking for a plugin's binary —
    /// and `plugin::auth::bin_candidates` already refuses one. Before this,
    /// `find_bin` did not: a manifest naming a `bin` that happened to match a
    /// file relative to wherever this app was launched from would resolve to
    /// it. Mutates the real `PATH`, so it needs the same fixture and the same
    /// lock `plugin::auth::bin_candidates_ignores_relative_path_entries` uses
    /// for the identical reason — see that test's own doc.
    #[test]
    fn find_bin_ignores_relative_path_entries() {
        let _env_guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let relative = format!("target/tickover-test-find-bin-{}", std::process::id());
        let dir = std::env::current_dir()
            .expect("cwd resolvable in test env")
            .join(&relative);
        std::fs::create_dir_all(&dir).unwrap();
        let name = format!("tickover-test-find-bin-{}", std::process::id());
        let bin = dir.join(&name);
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        make_executable(&bin);
        // If this does not hold, `relative` cannot resolve to `bin` from the
        // test process's own cwd no matter what `find_bin` does with it, and
        // `found == None` below would prove nothing — the exact trap
        // `bin_candidates_ignores_relative_path_entries`'s own doc names.
        assert!(
            std::path::Path::new(&relative).join(&name).is_file(),
            "the fixture must resolve relative to the cwd, or this proves nothing"
        );

        let real_path = std::env::var_os("PATH");
        let joined =
            std::env::join_paths([std::ffi::OsStr::new(""), std::ffi::OsStr::new(&relative)])
                .unwrap();
        std::env::set_var("PATH", &joined);
        let found = find_bin(&name);
        if let Some(p) = real_path {
            std::env::set_var("PATH", p);
        } else {
            std::env::remove_var("PATH");
        }

        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            found, None,
            "a relative PATH entry (including the empty component) must never be searched, \
             even one that would actually resolve from the crate root: {found:?}"
        );
    }

    /// npm's global installer puts a `.cmd` shim beside the real Windows
    /// binary, never a bare `codex` — the extensionless probe above would
    /// never match one of these, and before this test `find_bin` tried only
    /// `.exe`, so auto-ping silently never fired for an npm-global install.
    #[test]
    #[cfg(target_os = "windows")]
    fn find_bin_in_falls_back_to_a_cmd_shim_when_no_exe_exists() {
        let dir = temp_plugins_dir("find-bin-cmd-shim");
        std::fs::write(dir.join("codex.cmd"), "@echo off\r\n").unwrap();
        let found = find_bin_in(std::slice::from_ref(&dir), "codex");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(found, Some(dir.join("codex.cmd")));
    }

    /// A real `.exe` in an earlier-checked directory must win over a `.cmd`
    /// shim in a later one, matching `plugin::auth::bin_candidates`'s
    /// directory-outranks-suffix rule.
    #[test]
    #[cfg(target_os = "windows")]
    fn find_bin_in_prefers_an_earlier_directorys_exe_over_a_later_cmd() {
        let real = temp_plugins_dir("find-bin-real-exe");
        let shim = temp_plugins_dir("find-bin-shim-cmd");
        std::fs::write(real.join("codex.exe"), "").unwrap();
        std::fs::write(shim.join("codex.cmd"), "@echo off\r\n").unwrap();
        let found = find_bin_in(&[real.clone(), shim.clone()], "codex");
        std::fs::remove_dir_all(&real).ok();
        std::fs::remove_dir_all(&shim).ok();
        assert_eq!(found, Some(real.join("codex.exe")));
    }

    /// The auto-ping gate (fix 2): both the plugin's master enable and its
    /// ping toggle must be on — asked fresh on the tick that would otherwise
    /// fire the ping, not armed ahead of time, so a plugin disabled (or its
    /// ping cleared) a moment earlier is simply not asked again.
    #[test]
    fn plugin_ping_armed_requires_both_enable_and_ping_toggle() {
        assert!(plugin_ping_armed(true, true), "enabled + ping on: arm");
        assert!(
            !plugin_ping_armed(false, true),
            "a disabled plugin never pings"
        );
        assert!(
            !plugin_ping_armed(true, false),
            "ping toggle off never pings"
        );
        assert!(!plugin_ping_armed(false, false), "neither: never pings");
    }

    /// The one predicate behind both the tick's hidden-window gate and every
    /// `present_popover` call site's forced refresh: on screen, about to be
    /// shown, both, or neither.
    #[test]
    fn should_refresh_panel_is_true_when_visible_or_forced_or_both() {
        assert!(
            should_refresh_panel(true, false),
            "on screen: the tick's ordinary gate refreshes it"
        );
        assert!(
            should_refresh_panel(false, true),
            "about to be shown: every present path forces a refresh regardless of visibility"
        );
        assert!(
            should_refresh_panel(true, true),
            "on screen and about to be shown again: still a refresh"
        );
        assert!(
            !should_refresh_panel(false, false),
            "hidden and nothing forcing it: the one case a refresh is skipped"
        );
    }

    /// The regression: a second launch's note used to read as nothing to do
    /// once the window was already visible, even though "visible" never
    /// meant "on top" — dock mode, another app in front, the same
    /// window the note was trying to reach. The note is consumed either
    /// way; what changed is what happens with it.
    #[test]
    fn show_request_action_raises_a_visible_window_instead_of_dropping_the_request() {
        assert_eq!(show_request_action(false, false), ShowRequestAction::None);
        assert_eq!(show_request_action(false, true), ShowRequestAction::None);
        assert_eq!(
            show_request_action(true, false),
            ShowRequestAction::Present,
            "hidden: the ordinary present-and-place sequence"
        );
        assert_eq!(
            show_request_action(true, true),
            ShowRequestAction::Raise,
            "visible but possibly buried: raise it, don't drop the request"
        );
    }

    /// [`renewal_ping_due`]'s floor and its clamp of a `pinged_at` from the
    /// future — the same two cases `ping_due`'s own tests pin for the
    /// window ping — with the defensive no-value case (`renewal = None`)
    /// threaded through both: `None == None` must never read as "the same
    /// token pinged again", or a caller that ever passes `None` would never
    /// see a ping due at all.
    #[test]
    fn renewal_ping_due_respects_the_shared_floor_and_the_future_clamp() {
        assert!(
            !renewal_ping_due(NOW, NOW + 599, None, None),
            "inside the ten-minute floor: not due"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 600, None, None),
            "exactly the floor, nothing to compare: due"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 601, None, None),
            "past the floor: due"
        );
        assert!(
            !renewal_ping_due(NOW + 10_000, NOW, None, None),
            "a pinged_at from the future clamps to now, reading as just pinged"
        );
    }

    /// A [`RenewalRecord`] standing for "already credited once and still
    /// waiting to hear back, or already succeeded" — the shape most of the
    /// tests below need to stand in for `stored`, without each spelling out
    /// `attempts`/`last_run_failed` by hand.
    fn renewed(renewal: TokenRenewal) -> RenewalRecord {
        RenewalRecord {
            renewal,
            attempts: 1,
            last_run_failed: false,
        }
    }

    /// The bound the retry budget exists for: a lapsed token whose one
    /// attempt is still standing (never reported failed) must be pinged
    /// once, not once every floor forever.
    #[test]
    fn renewal_ping_due_fires_once_per_distinct_lapsed_expiry() {
        let first = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let later = TokenRenewal::Lapsed {
            expires_at: 1_800_000_000,
        };
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(first), None),
            "a new expiry, never pinged for: due (once the floor allows it)"
        );
        assert!(
            !renewal_ping_due(NOW, NOW + 600, Some(first), Some(renewed(first))),
            "the same expiry, its one attempt still unreported: not due, \
             whatever the floor says"
        );
        assert!(
            !renewal_ping_due(NOW, NOW + 60, Some(first), Some(renewed(first))),
            "still not due even well inside the floor — the dedup is checked first"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(later), Some(renewed(first))),
            "a later, different expiry — the CLI renewed and then lapsed again: due"
        );
    }

    /// The same bound, keyed on a 401's `TokenRenewal::Unauthorized::
    /// token_hash` rather than a lapsed chain's declared expiry —
    /// `renewal_ping_due` does not care which kind of value it was handed,
    /// but this pins the 401 path by name rather than leaving it to be
    /// inferred from the lapsed-expiry test above. Also proves the two
    /// kinds never collide even when the numbers inside them do: `Lapsed {
    /// expires_at: 42 }` (never seen here, but structurally in this
    /// function's reach) and `Unauthorized { token_hash: 42 }` compare
    /// unequal, being different variants.
    #[test]
    fn renewal_ping_due_fires_once_per_distinct_token_hash() {
        let seen = TokenRenewal::Unauthorized { token_hash: 42 };
        let different = TokenRenewal::Unauthorized { token_hash: 99 };
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(seen), None),
            "a 401 never renewed for before: due (once the floor allows it)"
        );
        assert!(
            !renewal_ping_due(NOW, NOW + 600, Some(seen), Some(renewed(seen))),
            "the same token's 401 already pinged for: not due"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(different), Some(renewed(seen))),
            "a different token_hash — the credential changed: due again"
        );
        assert!(
            renewal_ping_due(
                NOW,
                NOW + 600,
                Some(TokenRenewal::Lapsed { expires_at: 42 }),
                Some(renewed(seen)),
            ),
            "a Lapsed expiry and an Unauthorized token_hash sharing the same \
             number are not the same value — never wrongly deduped against \
             each other"
        );
    }

    /// The retry cadence's fast half: a run that ended without success is
    /// retried once the shared ten-minute floor passes again, for the first
    /// [`RENEWAL_FAST_ATTEMPTS`] attempts at one token.
    #[test]
    fn renewal_ping_due_allows_a_retry_after_a_failed_run() {
        let lapsed = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let failed_once = RenewalRecord {
            renewal: lapsed,
            attempts: 1,
            last_run_failed: true,
        };
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(lapsed), Some(failed_once)),
            "the one attempt so far ended without success: a retry is due \
             once the floor passes"
        );
        assert!(
            !renewal_ping_due(NOW, NOW + 599, Some(lapsed), Some(failed_once)),
            "still inside the floor, even though the run failed"
        );
    }

    /// The backoff's own shape: ten minutes apart for the first
    /// [`RENEWAL_FAST_ATTEMPTS`] failed attempts at one token, an hour apart
    /// past it — never refused outright, however many have piled up; only
    /// slowed.
    #[test]
    fn renewal_ping_due_slows_to_hourly_once_the_fast_attempts_are_spent() {
        let lapsed = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let after = |attempts: u8| RenewalRecord {
            renewal: lapsed,
            attempts,
            last_run_failed: true,
        };
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(lapsed), Some(after(1))),
            "attempt 1 failed: the fast, ten-minute cadence still applies"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(lapsed), Some(after(2))),
            "attempt 2 failed: still fast"
        );
        assert!(
            !renewal_ping_due(
                NOW,
                NOW + 600,
                Some(lapsed),
                Some(after(RENEWAL_FAST_ATTEMPTS))
            ),
            "attempt 3 failed: the fast attempts are spent, ten minutes is no \
             longer enough"
        );
        assert!(
            renewal_ping_due(
                NOW,
                NOW + 3600,
                Some(lapsed),
                Some(after(RENEWAL_FAST_ATTEMPTS))
            ),
            "attempt 3 failed: due again once the slow, hourly cadence passes"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 3600, Some(lapsed), Some(after(7))),
            "seven failed attempts: still the hourly cadence, never refused \
             outright"
        );
    }

    /// A run still in flight — or one whose outcome this app never heard
    /// back from — is never due again no matter how many attempts have
    /// piled up: `last_run_failed` alone gates a retry, `attempts` only
    /// picks its pace.
    #[test]
    fn renewal_ping_due_never_retries_a_run_still_in_flight_regardless_of_attempts() {
        let lapsed = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let in_flight = RenewalRecord {
            renewal: lapsed,
            attempts: 7,
            last_run_failed: false,
        };
        assert!(
            !renewal_ping_due(NOW, NOW + 3600, Some(lapsed), Some(in_flight)),
            "not reported failed: not due, however far past any floor"
        );
    }

    #[test]
    fn classify_renewal_reads_no_signal_as_not_wanted() {
        assert_eq!(
            classify_renewal(None, NOW, NOW + 600, None),
            RenewalOutcome::NotWanted
        );
        assert_eq!(
            classify_renewal(Some(TokenRenewal::No), NOW, NOW + 600, None),
            RenewalOutcome::NotWanted,
            "a TokenRenewal::No inside Some cannot reach here through the tick's \
             own scan, but must still read as NotWanted rather than panic"
        );
    }

    #[test]
    fn classify_renewal_tells_suppressed_from_due_by_floor_and_key() {
        let lapsed = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        // Inside the floor: suppressed regardless of any key. `Suppressed`
        // rather than `NotWanted` matters to the tick's own match: only
        // `NotWanted`/`Suppressed` fall through to the window-ping path (see
        // `RenewalOutcome::Suppressed`'s own doc for why that distinction,
        // not observable from this pure function alone, is the point of it).
        assert_eq!(
            classify_renewal(Some(lapsed), NOW, NOW + 599, None),
            RenewalOutcome::Suppressed,
            "still inside PING_MIN_INTERVAL_SECS: suppressed, not not-wanted"
        );
        // Past the floor, but already renewed for this exact expiry, and
        // that one attempt has not been reported failed.
        assert_eq!(
            classify_renewal(Some(lapsed), NOW, NOW + 600, Some(renewed(lapsed))),
            RenewalOutcome::Suppressed
        );
        // Past the floor, never renewed for this key: due, carrying it.
        let unauthorized = TokenRenewal::Unauthorized { token_hash: 42 };
        assert_eq!(
            classify_renewal(Some(unauthorized), NOW, NOW + 600, None),
            RenewalOutcome::Due {
                renewal: unauthorized
            }
        );
    }

    /// The reason [`classify_renewal_across_surfaces`] exists: two
    /// renewal-eligible surfaces on one plugin, sharing one `pinged_at` but
    /// each with its *own* `last_renewed_for` lookup, can still carry two
    /// different `TokenRenewal` values — surface A's already renewed for,
    /// surface B's not. Stopping the scan at A (suppressed) would silently
    /// starve B.
    #[test]
    fn classify_renewal_across_surfaces_does_not_stop_at_an_earlier_suppressed_surface() {
        let a = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let b = TokenRenewal::Unauthorized { token_hash: 99 };
        let surfaces = [("a".to_string(), Some(a)), ("b".to_string(), Some(b))];
        // A's own key is already recorded; B's key never has been.
        let outcome = classify_renewal_across_surfaces(surfaces, NOW, NOW + 600, |key| {
            (key == "a").then(|| renewed(a))
        });
        assert_eq!(
            outcome,
            Some(("b".to_string(), b)),
            "A is suppressed (already renewed for, under its own key), but B is \
             a distinct surface never renewed for under its own key: B must \
             still ping"
        );
    }

    #[test]
    fn classify_renewal_across_surfaces_reads_all_suppressed_as_nothing_due() {
        let a = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let surfaces = [("a".to_string(), Some(a)), ("b".to_string(), None)];
        // Keyed by surface, not a blanket answer: "b" never actually holds a
        // renewal to look up, so its own key must not be asked to agree.
        assert_eq!(
            classify_renewal_across_surfaces(surfaces, NOW, NOW + 600, |key| {
                (key == "a").then(|| renewed(a))
            }),
            None,
            "every surface either carries no signal or is already renewed \
             for: nothing due, same as if none had wanted one"
        );
    }

    #[test]
    fn classify_renewal_across_surfaces_with_no_signal_anywhere_is_not_due() {
        let surfaces: [(String, Option<TokenRenewal>); 2] = [
            ("a".to_string(), None),
            ("b".to_string(), Some(TokenRenewal::No)),
        ];
        assert_eq!(
            classify_renewal_across_surfaces(surfaces, NOW, NOW + 600, |_| None),
            None
        );
    }

    /// The bound [`LAST_RENEWED_FOR`]'s per-surface keying exists for: two
    /// surfaces on one plugin lapsed at once must each get their own
    /// "once per token" treatment rather than one overwriting the other's
    /// record — first tick, whichever comes first in iteration order pings;
    /// a later tick (past the shared floor again), the *other* surface is
    /// still never-renewed-for under its own key, so it pings too. Neither
    /// is suppressed by the other's key at any point.
    #[test]
    fn classify_renewal_across_surfaces_lets_two_lapsed_surfaces_each_ping_once() {
        let a = TokenRenewal::Lapsed {
            expires_at: 1_700_000_000,
        };
        let b = TokenRenewal::Unauthorized { token_hash: 7 };
        let surfaces = || {
            [
                ("claude-cli".to_string(), Some(a)),
                ("codex".to_string(), Some(b)),
            ]
        };

        // First tick: neither surface has ever been recorded — the first in
        // order (claude-cli) is due.
        let first = classify_renewal_across_surfaces(surfaces(), NOW, NOW + 600, |_| None);
        assert_eq!(first, Some(("claude-cli".to_string(), a)));

        // That ping is recorded under "claude-cli" only. A later tick, past
        // the shared floor again: "claude-cli" now reads its own key back
        // and is suppressed, but "codex" was never recorded under *its* own
        // key, so it is due — "claude-cli"'s record never touches it.
        let recorded_only_for_cli = |key: &str| (key == "claude-cli").then(|| renewed(a));
        let second =
            classify_renewal_across_surfaces(surfaces(), NOW, NOW + 1200, recorded_only_for_cli);
        assert_eq!(
            second,
            Some(("codex".to_string(), b)),
            "codex's own key was never recorded, so claude-cli's own renewal \
             must not suppress it"
        );
    }

    #[test]
    fn credit_renewal_starts_a_fresh_token_at_one_attempt() {
        let surface_key = format!("test-credit-fresh-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 42 };
        let (_, credited) = credit_renewal(&surface_key, renewal);
        assert_eq!(
            credited,
            RenewalRecord {
                renewal,
                attempts: 1,
                last_run_failed: false,
            }
        );
        assert_eq!(last_renewed_for(&surface_key), Some(credited));
    }

    #[test]
    fn credit_renewal_increments_attempts_for_a_retry_of_the_same_token() {
        let surface_key = format!("test-credit-retry-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 43 };
        let (_, first_credit) = credit_renewal(&surface_key, renewal);
        report_renewal_outcome(&surface_key, first_credit, RenewalPingOutcome::SpawnFailed);
        let (_, credited) = credit_renewal(&surface_key, renewal);
        assert_eq!(
            credited,
            RenewalRecord {
                renewal,
                attempts: 2,
                last_run_failed: false,
            },
            "crediting a retry both adds to the count and clears the failed flag"
        );
    }

    #[test]
    fn credit_renewal_resets_attempts_for_a_different_token() {
        let surface_key = format!("test-credit-reset-{}", std::process::id());
        let first = TokenRenewal::Lapsed { expires_at: 44 };
        let second = TokenRenewal::Lapsed { expires_at: 45 };
        let (_, first_credit) = credit_renewal(&surface_key, first);
        report_renewal_outcome(&surface_key, first_credit, RenewalPingOutcome::SpawnFailed);
        let (_, credited) = credit_renewal(&surface_key, second);
        assert_eq!(
            credited,
            RenewalRecord {
                renewal: second,
                attempts: 1,
                last_run_failed: false,
            },
            "a lapse the CLI renewed and then lapsed again differently starts \
             its own fresh budget rather than inheriting the earlier one's"
        );
    }

    #[test]
    fn credit_and_uncredit_renewal_round_trip() {
        let surface_key = format!("test-credit-roundtrip-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 42 };
        assert_eq!(last_renewed_for(&surface_key), None);
        let (_, credited) = credit_renewal(&surface_key, renewal);
        assert_eq!(last_renewed_for(&surface_key), Some(credited));
        uncredit_renewal(&surface_key, credited, None);
        assert_eq!(last_renewed_for(&surface_key), None);
    }

    #[test]
    fn uncredit_renewal_only_clears_the_exact_value_it_was_given() {
        let surface_key = format!("test-uncredit-exact-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 42 };
        let other = renewed(TokenRenewal::Lapsed { expires_at: 99 });
        let (_, credited) = credit_renewal(&surface_key, renewal);
        // A stale or unrelated uncredit report must never erase a credit it
        // does not name — the same guard that protects a newer, genuine
        // renewal from an undo about an earlier attempt.
        uncredit_renewal(&surface_key, other, None);
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(credited),
            "an uncredit naming a different value must leave the real one alone"
        );
        uncredit_renewal(&surface_key, credited, None);
        assert_eq!(last_renewed_for(&surface_key), None);
    }

    /// `uncredit_renewal`'s `previous` argument, not just its `credited`
    /// guard: undoing a retry's own credit must put the surface back exactly
    /// where it stood — still failed, still short of the budget — not erase
    /// the earlier failed attempt along with the retry that never ran.
    #[test]
    fn uncredit_renewal_restores_whatever_stood_there_before_this_credit() {
        let surface_key = format!("test-uncredit-restores-previous-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 46 };
        let (_, first_credit) = credit_renewal(&surface_key, renewal);
        report_renewal_outcome(&surface_key, first_credit, RenewalPingOutcome::SpawnFailed);

        let (previous, credited) = credit_renewal(&surface_key, renewal);
        assert_eq!(
            previous,
            Some(RenewalRecord {
                renewal,
                attempts: 1,
                last_run_failed: true,
            }),
            "sanity: the setup above must leave exactly one failed attempt \
             behind, or the restore assertion below proves nothing"
        );
        uncredit_renewal(&surface_key, credited, previous);
        assert_eq!(
            last_renewed_for(&surface_key),
            previous,
            "the retry never ran, so the record must read exactly as it did \
             before this credit — one failed attempt, not zero and not two"
        );
    }

    /// The three outcomes [`report_renewal_outcome`] treats as "not a
    /// success" — each spends the attempt `credit_renewal` already counted,
    /// rather than clearing it.
    #[test]
    fn report_renewal_outcome_marks_failed_for_every_non_success_outcome() {
        let cases: [(&str, RenewalPingOutcome); 3] = [
            ("spawn-failed", RenewalPingOutcome::SpawnFailed),
            ("killed", RenewalPingOutcome::Killed),
            ("unwaitable", RenewalPingOutcome::Unwaitable),
        ];
        for (label, outcome) in cases {
            let surface_key = format!("test-report-failed-{label}-{}", std::process::id());
            let renewal = TokenRenewal::Lapsed { expires_at: 47 };
            let (_, credited) = credit_renewal(&surface_key, renewal);
            report_renewal_outcome(&surface_key, credited, outcome);
            assert_eq!(
                last_renewed_for(&surface_key),
                Some(RenewalRecord {
                    last_run_failed: true,
                    ..credited
                }),
                "{label}: attempts must stand, last_run_failed must flip"
            );
        }
    }

    /// [`RenewalPingOutcome::from`] is the conversion `spawn_hello`'s
    /// background thread actually calls at its one call site — every case
    /// above constructs a [`RenewalPingOutcome`] directly, which proves
    /// [`report_renewal_outcome`]'s own logic but never proves this mapping
    /// runs true. [`RunOutcome::Killed`] and [`RunOutcome::Unwaitable`] need
    /// no process to exist first, so both are asserted here as pure
    /// conversions; [`RunOutcome::Unwaitable`] in particular is not reached
    /// by any other test in this file, since forcing an OS `wait` to fail
    /// after a child has already been killed and reaped is not something
    /// this suite can arrange.
    #[test]
    fn renewal_ping_outcome_from_run_outcome_maps_killed_and_unwaitable() {
        assert!(matches!(
            RenewalPingOutcome::from(&RunOutcome::Killed),
            RenewalPingOutcome::Killed
        ));
        assert!(matches!(
            RenewalPingOutcome::from(&RunOutcome::Unwaitable(std::io::Error::other(
                "wait failed"
            ))),
            RenewalPingOutcome::Unwaitable
        ));
    }

    /// The one [`RunOutcome`] arm that carries a value of its own
    /// ([`std::process::ExitStatus`]) must come through
    /// [`RenewalPingOutcome::from`] unchanged, not merely mapped to the
    /// right variant.
    #[cfg(unix)]
    #[test]
    fn renewal_ping_outcome_from_run_outcome_carries_the_exit_status_through() {
        use std::os::unix::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw(3 << 8);
        match RenewalPingOutcome::from(&RunOutcome::Exited(status)) {
            RenewalPingOutcome::Exited(s) => assert_eq!(s.code(), Some(3)),
            other => panic!("expected Exited, got {other:?}"),
        }
    }

    /// A shell invocation that exits with `code`, run directly (not through
    /// [`spawn_hello`]) to get a real [`std::process::ExitStatus`] off this
    /// platform's own shell — `/bin/sh -c "exit <code>"` on Unix, `cmd /C
    /// "exit <code>"` on Windows, the same `cmd` resolution
    /// `engine_logfile::shell_on_path` already relies on for its own tests.
    fn exiting_status(code: i32) -> std::process::ExitStatus {
        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.args(["/C", &format!("exit {code}")]);
            c
        } else {
            let mut c = std::process::Command::new("/bin/sh");
            c.args(["-c", &format!("exit {code}")]);
            c
        };
        cmd.status().expect("a shell on PATH")
    }

    #[test]
    fn report_renewal_outcome_marks_failed_for_a_nonzero_exit_but_not_a_zero_one() {
        let surface_key = format!("test-report-exit-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 48 };

        let (_, credited) = credit_renewal(&surface_key, renewal);
        let failed_status = exiting_status(1);
        report_renewal_outcome(
            &surface_key,
            credited,
            RenewalPingOutcome::Exited(failed_status),
        );
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(RenewalRecord {
                last_run_failed: true,
                ..credited
            }),
            "a non-zero exit must spend the attempt, not clear it"
        );

        let surface_key = format!("test-report-exit-success-{}", std::process::id());
        let (_, credited) = credit_renewal(&surface_key, renewal);
        let ok_status = exiting_status(0);
        report_renewal_outcome(
            &surface_key,
            credited,
            RenewalPingOutcome::Exited(ok_status),
        );
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(credited),
            "a run that exited 0 must be left exactly as credit_renewal left \
             it — this is what keeps the once-per-token rule for a success"
        );
    }

    #[test]
    fn report_renewal_outcome_ignores_a_report_for_a_different_renewal() {
        let surface_key = format!("test-report-different-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 49 };
        let other = TokenRenewal::Lapsed { expires_at: 50 };
        let (_, credited) = credit_renewal(&surface_key, renewal);
        let mismatched = RenewalRecord {
            renewal: other,
            ..credited
        };
        report_renewal_outcome(&surface_key, mismatched, RenewalPingOutcome::SpawnFailed);
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(credited),
            "a report naming a record this key does not currently hold must \
             never touch it"
        );
    }

    /// The same whole-record guard, but for the case it actually exists to
    /// catch — not a report naming a different `renewal` outright, but one
    /// that still names the *same* `renewal`, just an earlier attempt at it:
    /// a report [`spawn_hello`]'s background thread delivers after the tick
    /// has already credited a retry of that exact token.
    #[test]
    fn an_earlier_attempts_report_never_marks_a_later_attempt() {
        let surface_key = format!("test-report-earlier-attempt-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 61 };
        let (_, first_credit) = credit_renewal(&surface_key, renewal);
        report_renewal_outcome(&surface_key, first_credit, RenewalPingOutcome::SpawnFailed);
        let (_, credited) = credit_renewal(&surface_key, renewal);
        report_renewal_outcome(&surface_key, first_credit, RenewalPingOutcome::SpawnFailed);
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(RenewalRecord {
                renewal,
                attempts: 2,
                last_run_failed: false,
            }),
            "a report about the first attempt must never mark the second one failed"
        );
        assert_eq!(
            credited.attempts, 2,
            "sanity: the retry really is attempt 2"
        );
    }

    /// The three scenarios the renewal backoff exists for, end to end through
    /// the pure functions: a failed run is retried past the floor, three
    /// failed attempts slow the retries to hourly rather than stopping them,
    /// and a successful run is not retried at all.
    #[test]
    fn a_renewal_is_due_again_after_a_failed_run_once_the_floor_passes() {
        let surface_key = format!("test-renewal-retry-e2e-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 51 };
        let (_, credited) = credit_renewal(&surface_key, renewal);
        let status = exiting_status(1);
        report_renewal_outcome(&surface_key, credited, RenewalPingOutcome::Exited(status));
        let stored = last_renewed_for(&surface_key);
        assert!(
            renewal_ping_due(NOW, NOW + 600, Some(renewal), stored),
            "the run exited non-zero: due again once the floor passes"
        );
        assert!(
            !renewal_ping_due(NOW, NOW + 599, Some(renewal), stored),
            "still inside the floor, even though the run failed"
        );
    }

    #[test]
    fn a_renewal_slows_to_hourly_after_three_failed_attempts() {
        let surface_key = format!("test-renewal-slow-e2e-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 52 };
        for _ in 0..RENEWAL_FAST_ATTEMPTS {
            let (_, credited) = credit_renewal(&surface_key, renewal);
            report_renewal_outcome(&surface_key, credited, RenewalPingOutcome::SpawnFailed);
        }
        let stored = last_renewed_for(&surface_key);
        assert_eq!(stored.map(|r| r.attempts), Some(RENEWAL_FAST_ATTEMPTS));
        assert!(
            !renewal_ping_due(NOW, NOW + 600, Some(renewal), stored),
            "the fast attempts are spent: ten minutes is no longer enough"
        );
        assert!(
            renewal_ping_due(NOW, NOW + 3600, Some(renewal), stored),
            "but an hour is: the retries slow down, they never stop"
        );
    }

    #[test]
    fn a_successful_run_keeps_the_once_per_token_rule() {
        let surface_key = format!("test-renewal-success-e2e-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 53 };
        let (_, credited) = credit_renewal(&surface_key, renewal);
        let status = exiting_status(0);
        report_renewal_outcome(&surface_key, credited, RenewalPingOutcome::Exited(status));
        let stored = last_renewed_for(&surface_key);
        assert!(
            !renewal_ping_due(NOW, NOW + 600, Some(renewal), stored),
            "a run that exited 0 must not be retried"
        );
    }

    /// The dedupe state machine every once-per-outage log in this file
    /// shares: the first sighting of a missing key is reported (returns
    /// `true`), every one after it while still missing is not, and clearing
    /// it (as `ping_binary`/the probe thread do on success, with a plain
    /// `set.remove`) re-arms the next sighting. Tested as a pure function
    /// with no `Mutex`, no `diag::line`, and no filesystem or DNS involved —
    /// [`ping_binary`]'s own test below covers the effectful call site this
    /// backs.
    #[test]
    fn note_missing_reports_true_once_then_false_until_cleared() {
        let mut set = HashSet::new();
        assert!(
            note_missing(&mut set, "a"),
            "first sighting: this is what a caller logs"
        );
        assert!(
            !note_missing(&mut set, "a"),
            "still missing: already logged, no repeat"
        );
        set.remove("a");
        assert!(
            note_missing(&mut set, "a"),
            "missing again after clearing: a fresh outage, logged once more"
        );
    }

    /// `find_bin` failing is exactly what [`ping_binary`] exists to catch
    /// before anything else changes — see its own doc. Proven here as a
    /// small, direct unit test of the extracted resolver itself, rather than
    /// only through `run_renewal_ping`'s end-to-end behaviour below.
    #[test]
    fn ping_binary_returns_none_for_a_name_not_on_path() {
        let plugin_id = format!("test-ping-binary-missing-{}", std::process::id());
        let ping = manifest::PingConfig {
            bin: format!("tickover-test-nonexistent-binary-{}", std::process::id()),
            args: Vec::new(),
            renews_token: true,
        };
        assert_eq!(ping_binary(&plugin_id, &ping.bin), None);
    }

    /// A missing `[ping]` binary is caught by `ping_binary` before
    /// `run_renewal_ping` runs any of its own state changes. What this test
    /// can observe is only the end state — `plugin_pinged_at` unchanged, no
    /// credit recorded — which reads the same whether nothing was ever
    /// touched or something was touched and perfectly restored;
    /// `run_renewal_ping`'s own `let Some(bin) = ping_binary(..) else {
    /// return false; }`, ahead of every write, is what the code itself
    /// guarantees the former.
    #[test]
    fn run_renewal_ping_touches_nothing_when_the_binary_cannot_be_found() {
        let plugin_id = format!("test-renewal-missing-bin-{}", std::process::id());
        let surface_key = format!("test-renewal-missing-bin-surface-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 1 };
        let ping = manifest::PingConfig {
            bin: format!("tickover-test-nonexistent-binary-{}", std::process::id()),
            args: Vec::new(),
            renews_token: true,
        };

        let before = 1_700_000_000;
        config::set_plugin_pinged_at(&plugin_id, before);

        let spawned = run_renewal_ping(&plugin_id, &ping, surface_key.clone(), renewal, NOW);
        assert!(
            !spawned,
            "an unresolvable binary name must not read as spawned"
        );
        assert_eq!(
            config::plugin_pinged_at(&plugin_id),
            before,
            "unchanged by an attempt whose binary could not be found"
        );
        assert_eq!(
            last_renewed_for(&surface_key),
            None,
            "no credit recorded for an attempt whose binary could not be found"
        );
    }

    /// `localhost` always resolves without touching a real network — every
    /// platform this app ships on answers it from `/etc/hosts` or the
    /// equivalent, so this is free of the flakiness a real hostname lookup
    /// would bring into the suite.
    #[test]
    fn ping_host_reachable_resolves_localhost() {
        assert!(ping_host_reachable("localhost"));
    }

    /// `ping_host_reachable_with` forwards whatever its injected resolver
    /// answers for `host`, unchanged — see its own doc for what this does
    /// and does not prove: the mapping is tested here without a real DNS
    /// lookup, not that any hostname actually fails to resolve.
    #[test]
    fn ping_host_reachable_with_forwards_whatever_the_injected_resolver_answers() {
        assert!(ping_host_reachable_with("irrelevant", |_| true));
        assert!(!ping_host_reachable_with("irrelevant", |_| false));
    }

    /// A plugin declaring no `[http]` section at all (the log-file engine
    /// reads local files, not a network endpoint) has no host to check —
    /// always `Reachable`, the compatibility guarantee every log-file-backed
    /// manifest relies on.
    #[test]
    fn ping_network_gate_with_no_host_is_always_reachable() {
        let plugin_id = format!("test-ping-gate-no-host-{}", std::process::id());
        assert_eq!(ping_network_gate(&plugin_id, None), PingNetwork::Reachable);
    }

    /// A manifest whose `[[http.request]] url` spells `{option.<key>}`
    /// inside the host — the same shape `registry.rs`'s own trust-dialog
    /// disclosure test covers for `push_dest_host_for_disclosure`.
    fn option_host_manifest() -> PluginManifest {
        let toml = r#"
            id         = "ping-host-option-test"
            name       = "X"
            menu_label = "X"
            order      = 1
            engine     = "http-api"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode = "assumed"
            assumed = 300
            [windows.source]
            used_percent_path = "p"
            resets_at_path = "r"
            [http]
            [[http.request]]
            url = "https://{option.region}.example.com/usage"
            [[option]]
            key     = "region"
            label   = "Region"
            default = false
        "#;
        PluginManifest::from_str(toml).expect("valid manifest with an option in its request host")
    }

    /// A host spelling `{option.<key>}` must resolve to the *substituted*
    /// host — the one `engine_http` actually dials — never the literal
    /// placeholder text, which nothing can ever resolve and would read this
    /// plugin's ping as unreachable forever.
    #[test]
    fn ping_host_substitutes_option_placeholders_before_reading_the_host() {
        let m = option_host_manifest();
        assert_eq!(
            ping_host(&m).as_deref(),
            Some("false.example.com"),
            "the manifest's own default (`region = false`) is what the request would actually dial"
        );
    }

    /// The first ask for a plugin `ping_network_gate` has never probed
    /// before: no cached answer to trust, no probe in flight, so the state
    /// machine reports `Pending` and tells its caller to spawn one.
    #[test]
    fn ping_probe_decision_on_first_ask_is_pending_and_asks_to_spawn() {
        assert_eq!(
            ping_probe_decision(&PingProbe::default(), "example.com", Instant::now()),
            (PingNetwork::Pending, true)
        );
    }

    /// A cached answer younger than `PING_PROBE_TTL` is trusted outright —
    /// no probe spawned, whichever way it went.
    #[test]
    fn ping_probe_decision_reuses_a_fresh_result_without_spawning() {
        let at = Instant::now();
        let reachable = PingProbe {
            host: "example.com".to_string(),
            in_flight: false,
            started: None,
            last: Some((at, true)),
        };
        assert_eq!(
            ping_probe_decision(&reachable, "example.com", at),
            (PingNetwork::Reachable, false)
        );
        let unreachable = PingProbe {
            host: "example.com".to_string(),
            in_flight: false,
            started: None,
            last: Some((at, false)),
        };
        assert_eq!(
            ping_probe_decision(&unreachable, "example.com", at),
            (PingNetwork::Unreachable, false)
        );
    }

    /// Once a cached answer ages past `PING_PROBE_TTL`, it is no longer
    /// trusted — the state machine reports `Pending` and asks for a fresh
    /// probe exactly as it would for a plugin never asked about before.
    /// `now` is built by *adding* to the instant the answer was recorded at,
    /// never by subtracting from `Instant::now()` — `Instant - Duration`
    /// panics if the result would precede the monotonic clock's own epoch, a
    /// real risk on a fresh process with well under a minute of uptime.
    #[test]
    fn ping_probe_decision_spawns_again_once_the_cached_result_goes_stale() {
        let at = Instant::now();
        let stale = PingProbe {
            host: "example.com".to_string(),
            in_flight: false,
            started: None,
            last: Some((at, true)),
        };
        let later = at + PING_PROBE_TTL + Duration::from_secs(1);
        assert_eq!(
            ping_probe_decision(&stale, "example.com", later),
            (PingNetwork::Pending, true)
        );
    }

    /// A probe already `in_flight` for less than `PING_PROBE_DEADLINE` is
    /// ridden, not duplicated — `Pending`, same as a fresh cache miss, but
    /// telling its caller not to spawn a second one.
    #[test]
    fn ping_probe_decision_rides_a_probe_in_flight_for_less_than_the_deadline() {
        let started = Instant::now();
        let state = PingProbe {
            host: "example.com".to_string(),
            in_flight: true,
            started: Some(started),
            last: None,
        };
        let still_within = started + PING_PROBE_DEADLINE - Duration::from_secs(1);
        assert_eq!(
            ping_probe_decision(&state, "example.com", still_within),
            (PingNetwork::Pending, false)
        );
    }

    /// Past `PING_PROBE_DEADLINE`, a probe still `in_flight` answers
    /// `Unreachable` instead of `Pending` — but still without spawning a
    /// second thread to race the one still out there, which is what bounds
    /// a genuinely hung resolver to exactly one thread no matter how long
    /// the outage lasts.
    #[test]
    fn ping_probe_decision_answers_unreachable_once_an_in_flight_probe_outlives_the_deadline() {
        let started = Instant::now();
        let state = PingProbe {
            host: "example.com".to_string(),
            in_flight: true,
            started: Some(started),
            last: None,
        };
        let past_deadline = started + PING_PROBE_DEADLINE + Duration::from_secs(1);
        assert_eq!(
            ping_probe_decision(&state, "example.com", past_deadline),
            (PingNetwork::Unreachable, false)
        );
    }

    /// A cached answer (or an in-flight probe) for a *different* host — an
    /// `{option.<key>}` value flipped since it was recorded — is trusted for
    /// nothing: read exactly like a plugin never asked about before,
    /// regardless of how fresh the old answer is or whether a probe for the
    /// old host is still running.
    #[test]
    fn ping_probe_decision_treats_a_stored_answer_for_a_different_host_as_absent() {
        let at = Instant::now();
        let reachable_for_old_host = PingProbe {
            host: "old.example.com".to_string(),
            in_flight: false,
            started: None,
            last: Some((at, true)),
        };
        assert_eq!(
            ping_probe_decision(&reachable_for_old_host, "new.example.com", at),
            (PingNetwork::Pending, true),
            "a fresh, reachable answer for the old host must not be reused for the new one"
        );

        let in_flight_for_old_host = PingProbe {
            host: "old.example.com".to_string(),
            in_flight: true,
            started: Some(at),
            last: None,
        };
        assert_eq!(
            ping_probe_decision(&in_flight_for_old_host, "new.example.com", at),
            (PingNetwork::Pending, true),
            "a probe still running for the old host must not be ridden for the new one \
             — the caller spawns its own"
        );
    }

    /// The stamp half of a host flip: `ping_probe_decision` answers Pending
    /// for the new host, but the *old* host's verdict has to leave with it —
    /// stamped over in place, `last` would read next tick as a fresh answer
    /// about the new host.
    #[test]
    fn ping_probe_stamp_drops_the_old_hosts_verdict_on_a_flip() {
        let mut state = PingProbe {
            host: "old.example.com".to_string(),
            in_flight: false,
            started: None,
            last: Some((Instant::now(), false)),
        };
        ping_probe_stamp(&mut state, "new.example.com");
        assert!(
            state.last.is_none() && state.in_flight && state.host == "new.example.com",
            "the flip starts clean: {state:?}"
        );

        // Same-host respawn keeps `last` whatever its age — `ping_probe_stamp`
        // never reads the timestamp at all, only `ping_probe_decision` does,
        // so any instant here proves the same thing; dropping `last` on a
        // same-host respawn would only widen the window in which nothing is
        // known.
        let mut same = PingProbe {
            host: "example.com".to_string(),
            in_flight: false,
            started: None,
            last: Some((Instant::now(), true)),
        };
        ping_probe_stamp(&mut same, "example.com");
        assert!(
            same.last.is_some(),
            "a stale verdict for the same host is kept — it changes nothing"
        );
    }

    #[test]
    fn spawn_hello_marks_a_credited_renewal_failed_when_command_spawn_itself_fails() {
        // A directory path stands in for "exists but cannot actually be
        // executed" (permission denied, wrong architecture) — every OS
        // refuses to `exec` a directory, so `Command::spawn` fails the same
        // way here as it would on a real unexecutable file, without needing
        // platform-specific permission bits.
        let dir = std::env::temp_dir().join(format!(
            "tickover-spawn-hello-unexecutable-{}-{}",
            std::process::id(),
            now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        let surface_key = format!("test-spawn-hello-unexecutable-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 7 };
        // Production credits *before* calling `spawn_hello` at all (see
        // `credit_renewal`'s own doc for why) — set up directly here since
        // this test drives `spawn_hello` itself, one layer below that call
        // site.
        let (_, credited) = credit_renewal(&surface_key, renewal);

        let spawned = spawn_hello(
            dir.clone(),
            Vec::new(),
            Some((surface_key.clone(), credited)),
        );
        assert!(
            spawned,
            "the background thread itself starts; only Command::spawn inside it fails"
        );

        // `Command::spawn` fails, and reports it, on that background thread
        // — polled rather than asserted immediately, since nothing here
        // waits on it directly.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while last_renewed_for(&surface_key).is_some_and(|r| !r.last_run_failed)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(RenewalRecord {
                last_run_failed: true,
                ..credited
            }),
            "a process that never actually started must spend part of the \
             retry budget, not vanish or stay marked as still running"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `bin`/`args` for a shell invocation that exits with `code`, resolvable
    /// by bare name the way [`Command::new`](std::process::Command::new)
    /// searches `PATH` on every platform — `sh -c "exit <code>"` on Unix,
    /// `cmd /C "exit <code>"` on Windows, run through [`spawn_hello`] itself
    /// rather than synchronously (see [`exiting_status`] for that half).
    fn spawn_hello_exiting_with(code: i32) -> (std::path::PathBuf, Vec<String>) {
        if cfg!(windows) {
            (
                std::path::PathBuf::from("cmd"),
                vec!["/C".to_string(), format!("exit {code}")],
            )
        } else {
            (
                std::path::PathBuf::from("sh"),
                vec!["-c".to_string(), format!("exit {code}")],
            )
        }
    }

    #[test]
    fn spawn_hello_marks_a_credited_renewal_failed_after_a_nonzero_exit() {
        let surface_key = format!("test-spawn-hello-nonzero-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 8 };
        let (_, credited) = credit_renewal(&surface_key, renewal);

        let (bin, args) = spawn_hello_exiting_with(1);
        let spawned = spawn_hello(bin, args, Some((surface_key.clone(), credited)));
        assert!(spawned, "the background thread starts and runs the shell");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while last_renewed_for(&surface_key).is_some_and(|r| !r.last_run_failed)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(RenewalRecord {
                last_run_failed: true,
                ..credited
            }),
            "a run that exits non-zero must be reported as failed, spending \
             part of the retry budget rather than clearing the credit"
        );
    }

    #[test]
    fn spawn_hello_leaves_a_credited_renewal_unmarked_after_a_successful_exit() {
        let surface_key = format!("test-spawn-hello-success-{}", std::process::id());
        let renewal = TokenRenewal::Lapsed { expires_at: 9 };
        let (_, credited) = credit_renewal(&surface_key, renewal);

        let (bin, args) = spawn_hello_exiting_with(0);
        let spawned = spawn_hello(bin, args, Some((surface_key.clone(), credited)));
        assert!(spawned, "the background thread starts and runs the shell");

        // Nothing observable changes on success, so there is no condition to
        // poll for — a short, fixed wait well past a fast local shell exit is
        // what the rest of this module's own async tests use too.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(
            last_renewed_for(&surface_key),
            Some(credited),
            "a successful exit must leave the record exactly as \
             credit_renewal left it"
        );
    }

    // ── plugin id dedup (fix 9) ────────────────────────────────────────────

    #[test]
    fn dedup_plugin_ids_keeps_only_the_first_manifest_with_a_duplicate_id() {
        let manifests = vec![stub_manifest("codex", 10), stub_manifest("codex", 20)];
        let out = dedup_plugin_ids(manifests);
        assert_eq!(
            out.len(),
            1,
            "a duplicate id must not double up the plugin's cache slot"
        );
        assert_eq!(
            out[0].order, 10,
            "the first manifest with this id (by order,id) wins"
        );
    }

    #[test]
    fn dedup_plugin_ids_keeps_every_manifest_when_ids_are_distinct() {
        let manifests = vec![stub_manifest("alpha", 10), stub_manifest("beta", 20)];
        let out = dedup_plugin_ids(manifests);
        assert_eq!(
            out.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
    }

    /// Distinct plugin ids can still spell the same reading id — plugin
    /// `claude-cli`'s default surface and plugin `claude`'s `cli` surface both
    /// produce `"claude-cli"`. Left in, both would file readings under the
    /// same window-model cache slot; this is what keeps that from ever
    /// happening rather than merely logging that it did.
    #[test]
    fn dedup_plugin_ids_drops_a_later_plugin_whose_reading_id_collides_with_an_earlier_ones() {
        let claude = claude_like_two_surface_manifest(); // id "claude", order 20, surface "cli"
        let impostor = stub_manifest("claude-cli", 30); // default surface reads as "claude-cli" too
        assert_eq!(
            surface_reading_id("claude", "cli"),
            "claude-cli",
            "the collision this test is about"
        );

        let out = dedup_plugin_ids(vec![claude, impostor]);
        assert_eq!(
            out.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["claude"],
            "the earlier-loaded manifest (by order) keeps its reading id; the later one is dropped whole"
        );
    }

    /// The collision is symmetric in spelling but not in outcome: whichever
    /// manifest sorts first survives, whichever surface of it happens to
    /// produce the shared reading id.
    #[test]
    fn dedup_plugin_ids_reading_id_collision_keeps_whichever_manifest_loads_first() {
        let impostor = stub_manifest("claude-cli", 5); // now the lower order
        let claude = claude_like_two_surface_manifest(); // order 20
        let out = dedup_plugin_ids(vec![impostor, claude]);
        assert_eq!(
            out.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["claude-cli"],
            "order, not which plugin id looks more legitimate, decides the winner"
        );
    }

    // ── forget_changed_manifests: reload-time throttle invalidation ─────────

    /// The pacing knobs `forget_changed_manifests`'s own tests drive
    /// `throttle::decide` with — a floor wide enough that a served-vs-fetched
    /// answer a second later is unambiguous.
    fn forget_test_limits() -> throttle::Limits {
        throttle::Limits {
            min_interval: Duration::from_secs(55),
            backoff_start: Duration::from_secs(60),
            backoff_max: Duration::from_secs(900),
            unauthorized_retry: Duration::from_secs(3600),
        }
    }

    #[test]
    fn forget_changed_manifests_only_forgets_the_id_whose_manifest_actually_changed() {
        let t0 = Instant::now();
        let limits = forget_test_limits();
        let fp = throttle::fingerprint("tok", &BTreeMap::new());
        let unchanged = throttle::key("rl-keep", "default");
        let edited = throttle::key("rl-edit", "default");

        for surface in [&unchanged, &edited] {
            assert_eq!(
                throttle::decide(surface, fp, limits, t0),
                throttle::Decision::Fetch
            );
            throttle::record_success(surface, fp, stub_reading("x"));
        }

        let old = vec![stub_manifest("rl-keep", 1), stub_manifest("rl-edit", 2)];
        let new = vec![
            stub_manifest("rl-keep", 1),
            stub_manifest("rl-edit", 99), // same id, different `order`
        ];
        forget_changed_manifests(&old, &new);

        assert!(
            matches!(
                throttle::decide(&unchanged, fp, limits, t0 + Duration::from_secs(1)),
                throttle::Decision::Serve(_)
            ),
            "an id whose manifest did not change keeps its cached reading"
        );
        assert_eq!(
            throttle::decide(&edited, fp, limits, t0 + Duration::from_secs(1)),
            throttle::Decision::Fetch,
            "an edited manifest is asked at once rather than served the pre-edit reading"
        );
    }

    #[test]
    fn forget_changed_manifests_forgets_an_id_that_disappeared() {
        let t0 = Instant::now();
        let limits = forget_test_limits();
        let fp = throttle::fingerprint("tok", &BTreeMap::new());
        let removed = throttle::key("rl-gone", "default");

        assert_eq!(
            throttle::decide(&removed, fp, limits, t0),
            throttle::Decision::Fetch
        );
        throttle::record_success(&removed, fp, stub_reading("x"));

        forget_changed_manifests(&[stub_manifest("rl-gone", 1)], &[]);

        assert_eq!(
            throttle::decide(&removed, fp, limits, t0 + Duration::from_secs(1)),
            throttle::Decision::Fetch,
            "a plugin removed from the manifest set must not leave its state behind"
        );
    }

    // ── load_plugins_from: pure read, never reseeds ─────────────────────────

    #[test]
    fn load_plugins_from_reads_an_empty_dir_as_empty_never_reseeding_it() {
        // A directory that exists but holds no `*.toml` at all — e.g. every
        // plugin manifest was just removed. `load_plugins_from` must never
        // call `seed::seed_if_empty` (that's `main`'s and `reset-plugins`'
        // job, not a reload's) — otherwise reopening Settings after deleting
        // the last plugin would silently resurrect codex/claude.
        let dir = temp_plugins_dir("empty-no-reseed");
        let found = load_plugins_from(&dir);
        std::fs::remove_dir_all(&dir).ok();

        assert!(
            found.is_empty(),
            "an empty plugins dir must stay empty on a plain reload"
        );
    }

    #[test]
    fn load_plugins_from_reads_and_sorts_whatever_manifests_are_actually_present() {
        let dir = temp_plugins_dir("reads-present");
        std::fs::write(dir.join("b.toml"), stub_manifest_toml("bbb", 20)).expect("write fixture");
        std::fs::write(dir.join("a.toml"), stub_manifest_toml("aaa", 10)).expect("write fixture");

        let found = load_plugins_from(&dir);
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            found.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["aaa", "bbb"]
        );
    }

    /// The count in the one-line summary `load_plugins_from` logs comes from
    /// what it actually parsed — not a directory listing taken before it ever
    /// tried, which would count a manifest this same call is about to reject.
    #[test]
    fn load_plugins_from_logs_the_count_it_actually_parsed_not_a_raw_directory_listing() {
        let dir = temp_plugins_dir("logs-parsed-count");
        std::fs::write(dir.join("a.toml"), stub_manifest_toml("aaa", 10)).expect("write fixture");
        std::fs::write(dir.join("b.toml"), stub_manifest_toml("bbb", 20)).expect("write fixture");
        std::fs::write(dir.join("broken.toml"), "not valid toml at all").expect("write fixture");
        let _ = diag::take_recorded(); // drain anything left on this thread

        let found = load_plugins_from(&dir);
        let lines = diag::take_recorded();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(found.len(), 2, "the broken manifest is skipped, not loaded");
        assert!(
            lines.iter().any(|l| l.contains("loaded 2 plugin manifest")
                && l.contains(&dir.display().to_string())),
            "expected a summary naming the parsed count (2, not 3) and the directory: {lines:?}"
        );
    }

    // ── plugin manager actions: native-dialog output parsing ───────────────

    #[test]
    fn confirm_parse_only_true_for_the_remove_button_text() {
        assert!(
            confirm_parse("button returned:Remove\n"),
            "the osascript success text confirms"
        );
        assert!(
            confirm_parse("button returned:Remove"),
            "trailing newline is optional"
        );
        assert!(
            confirm_parse("button returned:Remove, gave up:false"),
            "must tolerate other fields in the AppleEvent record, not just this exact single-field form"
        );
        assert!(
            !confirm_parse("button returned:Cancel"),
            "the Cancel button must never confirm"
        );
        assert!(
            !confirm_parse(""),
            "empty output (unexpected format) must never confirm"
        );
        assert!(
            !confirm_parse("garbage"),
            "an unrecognized format must never confirm"
        );
    }

    /// One function now serves both pickers' raw output: macOS's `choose
    /// file` stdout (a POSIX path, usually with a trailing newline) and the
    /// Windows dialog's buffer (read up to its first NUL, no newline at all).
    /// Both shapes exercised here so merging them didn't quietly drop either
    /// platform's coverage.
    #[test]
    fn parse_picked_path_trims_and_rejects_empty() {
        assert_eq!(
            parse_picked_path("/Users/x/plugin.toml\n"),
            Some(std::path::PathBuf::from("/Users/x/plugin.toml")),
            "macOS: trailing newline trimmed"
        );
        assert_eq!(
            parse_picked_path("/Users/x/plugin.toml"),
            Some(std::path::PathBuf::from("/Users/x/plugin.toml")),
            "no trailing newline is also accepted"
        );
        assert_eq!(
            parse_picked_path(r"C:\Users\x\plugin.toml"),
            Some(std::path::PathBuf::from(r"C:\Users\x\plugin.toml")),
            "Windows: no newline to trim, the whole buffer is the path"
        );
        assert_eq!(
            parse_picked_path(""),
            None,
            "empty output must not become an empty path"
        );
        assert_eq!(
            parse_picked_path("   \n"),
            None,
            "whitespace-only output must not become a path"
        );
    }

    #[test]
    fn applescript_escape_neutralizes_quotes_and_backslashes() {
        assert_eq!(applescript_escape("plain"), "plain");
        assert_eq!(applescript_escape(r#"say "hi""#), r#"say \"hi\""#);
        assert_eq!(applescript_escape(r"back\slash"), r"back\\slash");
        // A hostile plugin id (the manifest schema only requires it
        // non-empty — free text otherwise) can't break out of the dialog
        // string it's interpolated into.
        assert_eq!(
            applescript_escape(r#"x" & (do shell script "rm -rf ~") & ""#),
            r#"x\" & (do shell script \"rm -rf ~\") & \""#
        );
    }

    // ── plugin manager actions: id -> manifest path resolution ─────────────

    /// A fresh temp dir per test, mirroring `plugin::seed::tests::temp_dir`
    /// (no external tempdir crate — `std::env::temp_dir()` + a unique suffix).
    fn temp_plugins_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tickover-main-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn the_signature_sits_beside_the_index_it_signs() {
        // minisign's own convention, and the reason the publisher does not
        // have to configure a second URL anywhere: `minisign -Sm index.toml`
        // writes `index.toml.minisig` next to it, and that is where this
        // looks. Whatever registry URL is in use, including a self-hosted one.
        assert_eq!(
            signature_url(DEFAULT_REGISTRY_URL),
            format!("{DEFAULT_REGISTRY_URL}.minisig")
        );
        assert_eq!(
            signature_url("https://example.com/some/where/index.toml"),
            "https://example.com/some/where/index.toml.minisig"
        );
    }

    #[test]
    fn plugin_manifest_target_resolves_a_safe_id_inside_the_plugins_dir() {
        let dir = temp_plugins_dir("target-ok");
        let target = plugin_manifest_target(&dir, "my-plugin_2");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(target, Some(dir.join("my-plugin_2.toml")));
    }

    #[test]
    fn plugin_manifest_target_rejects_an_id_that_escapes_the_plugins_dir() {
        let dir = temp_plugins_dir("target-escape");
        // `..` components walk the target's parent up and out of `dir`
        // entirely — this must be rejected even though
        // `plugin::manifest::validate` already forbids such an `id` at parse
        // time (defence in depth, see the function's own docs).
        let target = plugin_manifest_target(&dir, "../../evil");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            target, None,
            "a path-traversal id must never resolve to a write target"
        );
    }

    #[test]
    fn plugin_manifest_target_rejects_an_absolute_id() {
        let dir = temp_plugins_dir("target-absolute");
        // `PathBuf::join` with an absolute-looking `id` (a leading `/`) would
        // otherwise replace `dir` wholesale.
        let target = plugin_manifest_target(&dir, "/tmp/evil");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            target, None,
            "an absolute-looking id must never resolve to a write target"
        );
    }

    #[test]
    fn find_plugin_manifest_path_matches_by_parsed_id_not_filename() {
        let dir = temp_plugins_dir("by-id");
        // Filename deliberately doesn't match the manifest's own id, proving
        // the match is on the parsed `id`, not the file's name.
        let manifest_path = dir.join("weird-name.toml");
        std::fs::write(&manifest_path, stub_manifest_toml("real-id", 5)).expect("write fixture");

        let found = find_plugin_manifest_path(&dir, "real-id");
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(found, Some(manifest_path));
    }

    #[test]
    fn find_plugin_manifest_path_does_not_fall_back_to_the_id_dot_toml_naming_convention() {
        let dir = temp_plugins_dir("no-fallback");
        // No file in the directory parses successfully to this id (it was
        // broken by hand) — even though a same-named file exists, matching
        // the naming convention `add-plugin` writes new imports under, it
        // must NOT be returned: `remove-plugin` deletes whatever this
        // returns, and guessing by filename risks deleting the wrong file
        // (see `find_plugin_manifest_path`'s own docs).
        let conventional = dir.join("codex.toml");
        std::fs::write(&conventional, "not valid toml at all").expect("write fixture");

        let found = find_plugin_manifest_path(&dir, "codex");
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            found, None,
            "a broken manifest must never be resolved by filename alone"
        );
    }

    #[test]
    fn find_plugin_manifest_path_is_none_when_nothing_matches() {
        let dir = temp_plugins_dir("missing");
        std::fs::write(dir.join("other.toml"), stub_manifest_toml("other", 1))
            .expect("write fixture");

        let found = find_plugin_manifest_path(&dir, "nowhere");
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(found, None);
    }

    /// Two files declaring the same id must resolve to the one
    /// `plugin::manifest::load_dir` actually keeps — lowest `order`, ties
    /// broken by path, the same rule `dedup_plugin_ids` relies on to call the
    /// loser a duplicate. Directory-listing order is neither, and is not even
    /// alphabetical on every filesystem this runs on, so pinning a single
    /// pair of names only ever proves the point on a filesystem whose
    /// `read_dir` happens to disagree with the correct answer: one that
    /// hands entries back in name order already puts the low-`order` file
    /// first even to a scan that never sorts at all. Two pairs, with the
    /// low-`order` file at opposite ends of the alphabet in each, closes
    /// that gap — whichever way this filesystem's `read_dir` orders the two
    /// names, at least one pair puts the correct answer somewhere other
    /// than "whichever entry the scan meets first".
    #[test]
    fn find_plugin_manifest_path_resolves_a_duplicate_id_the_way_the_loader_would() {
        for (low_name, high_name) in [
            ("aaa-shadowed.toml", "zzz-winner.toml"),
            ("zzz-shadowed.toml", "aaa-winner.toml"),
        ] {
            let dir = temp_plugins_dir("duplicate-id");
            let wins = dir.join(low_name);
            let loses = dir.join(high_name);
            std::fs::write(&wins, stub_manifest_toml("dup", 1)).expect("write fixture");
            std::fs::write(&loses, stub_manifest_toml("dup", 9)).expect("write fixture");

            let found = find_plugin_manifest_path(&dir, "dup");
            std::fs::remove_dir_all(&dir).ok();

            assert_eq!(
                found,
                Some(wins),
                "the lowest-`order` file ({low_name}) wins a duplicate id, not whichever \
                 the scan meets first"
            );
        }
    }

    /// A metadata read that fails for a reason other than absence — here, a
    /// directory whose search permission was pulled out from under it — must
    /// answer "not free", the same as a removal that failed outright a few
    /// lines below it. Answering "free" is what let Remove wipe a plugin's
    /// settings while its manifest was still sitting there, unreadable
    /// rather than gone.
    #[test]
    #[cfg(unix)]
    fn remove_unparsable_remnant_treats_an_unreadable_metadata_as_not_free() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_plugins_dir("remnant-metadata-error");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o600))
            .expect("deny traversal into the directory");

        let free = remove_unparsable_remnant(&dir, "acme");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("restore permissions so cleanup can remove the directory");
        std::fs::remove_dir_all(&dir).ok();

        assert!(
            !free,
            "a metadata error that is not NotFound must not read as an empty slot"
        );
    }

    // ── Registry: check-updates / install / update ────────────────────────
    // Every test here is hermetic — `registry::fetch_text`/`fetch_bytes`
    // (the module's two network calls) are never invoked; fixtures are built
    // directly or via `RegistryIndex::from_str`/`PluginManifest::from_str` on
    // in-memory text.

    /// `hash_installed_manifests` is the file-read-and-sha256 half of "Check
    /// updates" moved onto the worker thread — this exercises exactly that
    /// half, with no network and no UI thread involved, matching a manifest
    /// by id (not by filename, same rule as `find_plugin_manifest_path`) and
    /// carrying the caller's `version` straight through unexamined.
    #[test]
    fn hash_installed_manifests_reads_and_hashes_by_id_and_keeps_the_given_version() {
        let dir = temp_plugins_dir("hash-installed");
        let bytes = stub_manifest_toml("real-id", 5);
        std::fs::write(dir.join("whatever-filename.toml"), &bytes).expect("write fixture");

        let out = hash_installed_manifests(
            &dir,
            &[
                ("real-id".to_string(), "3.2.1".to_string()),
                ("not-installed".to_string(), "9.9.9".to_string()),
            ],
        );
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            out,
            vec![
                (
                    "real-id".to_string(),
                    registry::sha256_hex(bytes.as_bytes()),
                    "3.2.1".to_string(),
                ),
                (
                    "not-installed".to_string(),
                    UNREADABLE_MANIFEST_SHA.to_string(),
                    "9.9.9".to_string(),
                ),
            ],
            "the id with a manifest on disk is hashed and keeps its given version; \
             the one without is still carried — with the sentinel hash, so the \
             registry row says installed-but-unreadable instead of offering an \
             Install that would either refuse to clobber or write a second file \
             under a different name for the same id"
        );
    }

    #[test]
    fn plugin_row_defaults_registry_fields_when_no_check_has_run() {
        let m = stub_manifest("codex", 10); // stub_manifest_toml sets no `version`
        let row = plugin_row(&m);
        assert_eq!(
            row.current_version.as_str(),
            "",
            "no `version` field -> blank, per the manifest schema"
        );
        assert_eq!(row.available_version.as_str(), "");
        assert!(!row.has_local_edits);
        assert_eq!(row.update_status, UpdateStatus::Idle);
        assert_eq!(row.update_error.as_str(), "");
    }

    #[test]
    fn plugin_row_carries_the_manifests_own_declared_version_as_current_version() {
        let toml = stub_manifest_toml("versioned", 1).replacen(
            "order      = 1",
            "order = 1\nversion = \"2.3.4\"",
            1,
        );
        let m = PluginManifest::from_str(&toml).expect("valid manifest with a version field");
        assert_eq!(plugin_row(&m).current_version.as_str(), "2.3.4");
    }

    /// `available` reaches this row the same way a not-yet-installed entry's
    /// `name`/`description`/`version` reach `registry_entry_row`'s — off
    /// whatever host serves `index.toml` — so a bidi override in it must
    /// never land on an already-installed plugin's update badge raw either.
    #[test]
    fn apply_update_badge_sanitizes_the_registry_declared_available_version() {
        let m = stub_manifest("acme", 1);
        let mut row = plugin_row(&m);

        apply_update_badge(&mut row, "1.1.0\u{202E}", true);

        assert_eq!(
            row.available_version.as_str(),
            tickover::plugin::sanitize_provider_text("1.1.0\u{202E}")
        );
        assert!(!row.available_version.contains('\u{202E}'));
        assert!(row.has_local_edits);
    }

    /// An argument containing whitespace, joined onto the others by a
    /// bare space, would read as more than one argument — `["say", "hello
    /// world"]` displayed no differently than `["say", "hello", "world"]`.
    #[test]
    fn ping_command_line_quotes_an_argument_that_contains_whitespace() {
        let ping = manifest::PingConfig {
            bin: "codex".to_string(),
            args: vec!["exec".to_string(), "say hello".to_string()],
            renews_token: false,
        };
        assert_eq!(ping_command_line(&ping), "codex exec \"say hello\"");
    }

    #[test]
    fn ping_command_line_leaves_ordinary_arguments_unquoted() {
        let ping = manifest::PingConfig {
            bin: "codex".to_string(),
            args: vec!["exec".to_string(), "hello".to_string()],
            renews_token: false,
        };
        assert_eq!(ping_command_line(&ping), "codex exec hello");
    }

    /// An argument that already carries a `"` is quoted (not left to look
    /// like it closes a neighbour's) with that quote escaped, so the pair
    /// added around the whole argument are unambiguously the outer ones.
    #[test]
    fn ping_command_line_escapes_a_quote_already_inside_an_argument() {
        let ping = manifest::PingConfig {
            bin: "codex".to_string(),
            args: vec!["say".to_string(), "a \"quoted\" word".to_string()],
            renews_token: false,
        };
        assert_eq!(
            ping_command_line(&ping),
            "codex say \"a \\\"quoted\\\" word\""
        );
    }

    fn make_registry_entry(id: &str, name: &str, version: &str, sha256: &str) -> RegistryEntry {
        RegistryEntry {
            id: id.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            description: Some(format!("{name} description")),
            manifest: format!("manifests/{id}.toml"),
            sha256: sha256.to_string(),
        }
    }

    #[test]
    fn fold_registry_diff_separates_updates_from_new_plugins() {
        let origin_sha = registry::sha256_hex(b"existing-origin-bytes");
        let moved_sha = registry::sha256_hex(b"existing-moved-bytes");
        let new_sha = registry::sha256_hex(b"brandnew-bytes");

        let index = RegistryIndex {
            schema_version: 1,
            plugins: vec![
                make_registry_entry("existing", "Existing", "1.1.0", &moved_sha),
                make_registry_entry("brandnew", "Brand New", "0.3.0", &new_sha),
            ],
        };

        let mut lockfile = registry::RegistryLockState::default();
        lockfile.set(
            "existing",
            registry::RegistryLockEntry {
                origin_registry_url: "https://example.com/index.toml".to_string(),
                origin_version: "1.0.0".to_string(),
                origin_sha256: origin_sha.clone(),
                installed_at: 0,
            },
        );
        let installed = vec![("existing".to_string(), origin_sha, "1.0.0".to_string())];

        let diff = fold_registry_diff(&index, &installed, &lockfile, &[]);

        assert_eq!(diff.updates.len(), 1);
        let (available, has_local_edits) = diff
            .updates
            .get("existing")
            .expect("existing has an update");
        assert_eq!(available, "1.1.0");
        assert!(
            !has_local_edits,
            "a pristine, still-matching local file is a safe overwrite"
        );
        assert_eq!(diff.new_rows.len(), 1);
        assert_eq!(diff.new_rows[0].id.as_str(), "brandnew");
        assert_eq!(diff.new_rows[0].name.as_str(), "Brand New");
        assert_eq!(diff.new_rows[0].version.as_str(), "0.3.0");
        assert_eq!(
            diff.new_rows[0].description.as_str(),
            "Brand New description"
        );
        assert_eq!(diff.new_rows[0].status, InstallStatus::Available);
        assert_eq!(diff.new_rows[0].error.as_str(), "");
    }

    /// `name`/`description`/`version` come off whatever host serves the
    /// registry's `index.toml` — this build's own, or a third-party one the
    /// user pointed it at — so a control character or a bidi override in any
    /// of the three must never reach the plugin-manager row raw. Built
    /// straight from a `RegistryEntry`, bypassing `RegistryIndex::validate`
    /// the way a caller only ever reaches this function after it: pinning
    /// that the row itself still refuses to trust it, should validation ever
    /// have a gap.
    #[test]
    fn registry_entry_row_sanitizes_name_description_and_version() {
        let mut entry = make_registry_entry(
            "acme",
            "Acme\nProvider\u{202E}",
            "1.0.0\u{202E}",
            "deadbeef",
        );
        entry.description = Some("reads\u{200B}your\ncredentials".to_string());

        let row = registry_entry_row(&entry);
        assert_eq!(
            row.name.as_str(),
            tickover::plugin::sanitize_provider_text("Acme\nProvider\u{202E}")
        );
        assert_eq!(
            row.description.as_str(),
            tickover::plugin::sanitize_provider_text("reads\u{200B}your\ncredentials")
        );
        assert_eq!(
            row.version.as_str(),
            tickover::plugin::sanitize_provider_text("1.0.0\u{202E}")
        );
        assert!(!row.name.contains('\n') && !row.name.contains('\u{202E}'));
        assert!(!row.description.contains('\n') && !row.description.contains('\u{200B}'));
        assert!(!row.version.contains('\u{202E}'));
    }

    /// `RegistryIndex::validate` lets a description run to
    /// `registry::REGISTRY_DESCRIPTION_MAX_CHARS` (256) — well past
    /// `tickover::plugin::PROVIDER_TEXT_MAX_CHARS`'s 64. Built at the length
    /// the longest description this repo ships happens to be, rather than
    /// read off `plugins/index.toml` itself, so this pins the sink's own cap
    /// instead of whatever that file says today.
    #[test]
    fn registry_entry_row_keeps_a_shipped_length_description_whole() {
        let longest_shipped: String = "x".repeat(83);
        let mut entry = make_registry_entry("acme", "Acme", "1.0.0", "deadbeef");
        entry.description = Some(longest_shipped.clone());

        let row = registry_entry_row(&entry);
        assert_eq!(row.description.as_str(), longest_shipped.as_str());
    }

    /// Past its own cap, the row's description ends in `…` rather than
    /// being cut silently the way `tickover::plugin::sanitize_provider_text`
    /// cuts a caption — reachable here only because this test, like the one
    /// above, builds the `RegistryEntry` directly rather than through
    /// `RegistryIndex::validate`, which never lets a description run this
    /// long in the first place.
    #[test]
    fn registry_entry_row_ellipsises_a_description_past_its_own_cap() {
        let over_cap = "x".repeat(registry::REGISTRY_DESCRIPTION_MAX_CHARS + 1);
        let mut entry = make_registry_entry("acme", "Acme", "1.0.0", "deadbeef");
        entry.description = Some(over_cap);

        let row = registry_entry_row(&entry);
        assert!(row.description.chars().count() <= registry::REGISTRY_DESCRIPTION_MAX_CHARS);
        assert!(row.description.ends_with('…'), "{}", row.description);
    }

    /// A validator refusal embeds the manifest's own offending text (a
    /// `client.bins` entry, a `path_env_join` value, a service name — see
    /// `PluginManifest::validate`'s own messages) — untrusted the same way
    /// a registry's `name`/`description` are, and the row above already
    /// routes those through a sanitiser. This one must too, or a control
    /// character/bidi override in a rejected manifest's own text reaches
    /// the plugin-manager row raw. `sanitize_trust_item`, not
    /// `sanitize_provider_text`: a refusal is a sentence, not a label, and
    /// the label-sized cap would cut one mid-word with nothing to say so —
    /// see the two tests below.
    #[test]
    fn handle_install_outcome_sanitizes_a_validator_refusal_before_it_reaches_the_row() {
        let entry = make_registry_entry("acme", "Acme", "1.0.0", "deadbeef");
        let registry_model: RegistryRows = Rc::new(VecModel::from(vec![RegistryPluginRow {
            id: ss("acme"),
            name: ss("Acme"),
            version: ss("1.0.0"),
            description: ss(""),
            status: InstallStatus::Installing,
            error: ss(""),
        }]));
        let plugin_model: PluginRows = Rc::new(VecModel::from(Vec::<PluginRow>::new()));
        let plugins: Plugins = Rc::new(RefCell::new(Vec::new()));

        let raw = "surface \"default\": a `keychain` auth step's `client.bins` entry \
                   \"\u{202E}evil\u{202E}\" must be a bare program name, not a path";
        let wrote = handle_install_outcome(
            PendingKind::Install,
            entry,
            InstallOutcome::Failed(raw.to_string()),
            &plugins,
            &plugin_model,
            &registry_model,
        );
        assert!(!wrote, "a failed fetch/verify never writes a manifest");

        let row = registry_model.row_data(0).expect("row still present");
        assert_eq!(row.status, InstallStatus::Failed);
        assert_eq!(row.error.as_str(), sanitize_trust_item(raw));
        assert!(!row.error.contains('\u{202E}'));
    }

    /// `install_write`/`update_write` can fail with an `io::Error` folded in
    /// with `.to_string()`, or with a string of their own before any I/O is
    /// attempted (this one: `update_write`'s "no installed manifest file
    /// found for id") — a path or id spelled out in the message either way,
    /// no more this app's own text than a validator's refusal is —
    /// `fail_pending_row` is the same sanitiser [`handle_install_outcome`]
    /// routes both through. Pinned directly against `fail_pending_row`
    /// rather than through `handle_install_outcome` itself: reaching this
    /// branch that way means going through `seed::plugins_dir()`, the real
    /// config directory this app writes to, which this test never touches.
    #[test]
    fn fail_pending_row_sanitizes_a_write_failure_before_it_reaches_the_row() {
        let m = stub_manifest("acme", 1);
        let plugin_model: PluginRows = Rc::new(VecModel::from(vec![plugin_row(&m)]));
        let plugins: Plugins = Rc::new(RefCell::new(vec![m]));
        let registry_model: RegistryRows = Rc::new(VecModel::from(Vec::<RegistryPluginRow>::new()));

        let raw = "no installed manifest file found for id \"acme\u{202E}\"";
        let wrote = fail_pending_row(
            PendingKind::Update,
            "acme",
            &plugins,
            &plugin_model,
            &registry_model,
            raw,
        );
        assert!(!wrote, "a write failure never counts as a landed write");

        let row = plugin_model.row_data(0).expect("row still present");
        assert_eq!(row.update_status, UpdateStatus::Failed);
        assert_eq!(row.update_error.as_str(), sanitize_trust_item(raw));
        assert!(!row.update_error.contains('\u{202E}'));
    }

    /// The case the cap raise is for: `registry::verify_and_prepare`'s own
    /// sha256-mismatch message is composed by this app, never quoted from a
    /// manifest, and `expected_sha_hex` is shortened here so the whole
    /// message sits under [`TRUST_ITEM_MAX_CHARS`] — nothing this short
    /// should ever be touched at all.
    #[test]
    fn handle_install_outcome_leaves_an_app_authored_refusal_under_the_cap_intact() {
        let entry = make_registry_entry("acme", "Acme", "1.0.0", "deadbeef");
        let registry_model: RegistryRows = Rc::new(VecModel::from(vec![RegistryPluginRow {
            id: ss("acme"),
            name: ss("Acme"),
            version: ss("1.0.0"),
            description: ss(""),
            status: InstallStatus::Installing,
            error: ss(""),
        }]));
        let plugin_model: PluginRows = Rc::new(VecModel::from(Vec::<PluginRow>::new()));
        let plugins: Plugins = Rc::new(RefCell::new(Vec::new()));

        let refusal = registry::verify_and_prepare(b"downloaded bytes", "x").unwrap_err();
        assert!(refusal.chars().count() <= TRUST_ITEM_MAX_CHARS, "{refusal}");
        handle_install_outcome(
            PendingKind::Install,
            entry,
            InstallOutcome::Failed(refusal.clone()),
            &plugins,
            &plugin_model,
            &registry_model,
        );
        let row = registry_model.row_data(0).expect("row still present");
        assert_eq!(row.error.as_str(), refusal);
    }

    /// The defect the cap raise closes, at the length two full sha256
    /// hashes actually run to: at the 64-character label cap this message
    /// used to end inside the *first* hash, silently. At
    /// [`TRUST_ITEM_MAX_CHARS`] that hash, and the field name around it,
    /// survive whole, and the cut that still has to happen is marked rather
    /// than silent.
    #[test]
    fn handle_install_outcome_marks_a_refusal_past_the_cap_with_an_ellipsis() {
        let entry = make_registry_entry("acme", "Acme", "1.0.0", "deadbeef");
        let registry_model: RegistryRows = Rc::new(VecModel::from(vec![RegistryPluginRow {
            id: ss("acme"),
            name: ss("Acme"),
            version: ss("1.0.0"),
            description: ss(""),
            status: InstallStatus::Installing,
            error: ss(""),
        }]));
        let plugin_model: PluginRows = Rc::new(VecModel::from(Vec::<PluginRow>::new()));
        let plugins: Plugins = Rc::new(RefCell::new(Vec::new()));

        let expected_sha_hex = registry::sha256_hex(b"correct-content");
        let refusal =
            registry::verify_and_prepare(b"totally-wrong-content", &expected_sha_hex).unwrap_err();
        assert!(refusal.chars().count() > TRUST_ITEM_MAX_CHARS, "{refusal}");
        handle_install_outcome(
            PendingKind::Install,
            entry,
            InstallOutcome::Failed(refusal.clone()),
            &plugins,
            &plugin_model,
            &registry_model,
        );
        let row = registry_model.row_data(0).expect("row still present");
        assert!(row.error.ends_with('…'), "{}", row.error);
        let leading: String = refusal.chars().take(TRUST_ITEM_MAX_CHARS).collect();
        assert!(
            leading.contains(&expected_sha_hex),
            "the wider cap must keep the expected hash whole: {leading}"
        );
        assert_eq!(
            row.error
                .chars()
                .take(TRUST_ITEM_MAX_CHARS)
                .collect::<String>(),
            leading,
            "leading content must survive the cut"
        );
        assert_eq!(row.error.chars().count(), TRUST_ITEM_MAX_CHARS + 1);
    }

    #[test]
    fn fold_registry_diff_flags_local_edits_when_overwrite_is_unsafe() {
        let origin_sha = registry::sha256_hex(b"origin-bytes");
        let edited_sha = registry::sha256_hex(b"user-edited-bytes");
        let moved_sha = registry::sha256_hex(b"registry-moved-bytes");

        let index = RegistryIndex {
            schema_version: 1,
            plugins: vec![make_registry_entry("prov", "Prov", "2.0.0", &moved_sha)],
        };
        let mut lockfile = registry::RegistryLockState::default();
        lockfile.set(
            "prov",
            registry::RegistryLockEntry {
                origin_registry_url: "https://example.com/index.toml".to_string(),
                origin_version: "1.0.0".to_string(),
                origin_sha256: origin_sha,
                installed_at: 0,
            },
        );
        let installed = vec![("prov".to_string(), edited_sha, "1.0.0".to_string())];

        let diff = fold_registry_diff(&index, &installed, &lockfile, &[]);

        assert_eq!(diff.updates.len(), 1);
        assert_eq!(diff.new_rows.len(), 0);
        let (_, has_local_edits) = diff.updates.get("prov").expect("prov has an update");
        assert!(
            has_local_edits,
            "the installed file diverged from its recorded origin"
        );
    }

    /// `broken`'s message comes straight from [`manifest::load_dir`], which
    /// quotes the unparsable file's own bytes back in its error — a bidi
    /// override or a run past [`TRUST_ITEM_MAX_CHARS`] must not reach this
    /// row any more than a validator refusal does on the sibling path
    /// [`handle_install_outcome`] routes through `fail_pending_row`.
    #[test]
    fn fold_registry_diff_sanitizes_an_unparsable_manifest_s_message_before_it_reaches_the_row() {
        let index = RegistryIndex {
            schema_version: 1,
            plugins: vec![make_registry_entry(
                "brandnew",
                "Brand New",
                "0.3.0",
                &registry::sha256_hex(b"brandnew-bytes"),
            )],
        };
        let lockfile = registry::RegistryLockState::default();
        let raw_msg = format!(
            "expected a table, found a string\u{202E}{}",
            "x".repeat(TRUST_ITEM_MAX_CHARS)
        );
        let broken = vec![("brandnew".to_string(), raw_msg.clone())];

        let diff = fold_registry_diff(&index, &[], &lockfile, &broken);

        assert_eq!(diff.new_rows.len(), 1);
        let row = &diff.new_rows[0];
        assert_eq!(row.status, InstallStatus::Failed);
        let expected = format!(
            "the installed brandnew.toml cannot be read — {}. \
             Remove or fix that file to install this plugin.",
            sanitize_trust_item(&raw_msg),
        );
        assert_eq!(row.error.as_str(), expected);
        assert!(!row.error.contains('\u{202E}'));
    }

    #[test]
    fn registry_summary_formats_the_fixed_template_and_omits_the_zero_half() {
        assert_eq!(registry_summary(1, 2), "1 update, 2 new");
        assert_eq!(registry_summary(0, 2), "2 new");
        assert_eq!(registry_summary(1, 0), "1 update");
        assert_eq!(
            registry_summary(0, 0),
            "",
            "never invoked for the 0/0 case (that's status 4), but must not panic"
        );
    }

    #[test]
    fn relative_checked_at_buckets_elapsed_time() {
        assert_eq!(relative_checked_at(0), "just now");
        assert_eq!(relative_checked_at(59), "just now");
        assert_eq!(relative_checked_at(60), "1m ago");
        assert_eq!(relative_checked_at(125), "2m ago");
        assert_eq!(relative_checked_at(3600), "1h ago");
        assert_eq!(relative_checked_at(86399), "23h ago");
        assert_eq!(relative_checked_at(86400), "1d ago");
    }

    #[test]
    fn all_allowed_hosts_dedups_case_insensitively_across_surfaces_in_first_seen_order() {
        let toml = r#"
            id         = "x"
            name       = "X"
            menu_label = "X"
            order      = 1
            engine     = "http-api"
            [[windows]]
            label = "5H"
            role  = "primary"
            [windows.period]
            mode = "assumed"
            assumed = 300
            [windows.source]
            used_percent_path = "p"
            resets_at_path = "r"
            [http]
            [[http.request]]
            url = "https://api.example.com/usage"
            [[surface]]
            id = "cli"
            label = "CLI"
            allowed_hosts = ["Api.Example.com", "other.example.com"]
            [[surface]]
            id = "desktop"
            label = "Desktop"
            opt_in = true
            allowed_hosts = ["other.example.com", "third.example.com"]
        "#;
        let m = PluginManifest::from_str(toml).expect("valid manifest");
        assert_eq!(
            all_allowed_hosts(&m),
            vec![
                "Api.Example.com".to_string(),
                "other.example.com".to_string(),
                "third.example.com".to_string()
            ],
            "case-insensitive de-dup keeps the first-seen spelling, in first-seen order"
        );
    }

    #[test]
    fn build_trust_message_discloses_id_engine_auth_chain_and_untrusted_hosts() {
        let disclosure = TrustDisclosure {
            engine: EngineKind::HttpApi,
            auth_types: vec![
                manifest::AuthType::CredentialsFile,
                manifest::AuthType::Keychain,
            ],
            dest_hosts: vec![
                "api.example.com".to_string(),
                "evil.example.com".to_string(),
            ],
            untrusted_hosts: vec!["evil.example.com".to_string()],
            local_files: Vec::new(),
            credential_sources: vec!["keychain \"svc\"".to_string()],
            ping: None,
            requires_approval: true,
        };
        let allowed_hosts = vec!["api.example.com".to_string()];
        let (short, detailed) = build_trust_message("some-plugin", &disclosure, &allowed_hosts);

        assert!(short.contains("some-plugin"), "short: {short}");
        assert!(short.contains("credentials-file"), "short: {short}");
        assert!(
            short.contains("keychain \"svc\""),
            "the first screen names the credential source, not just the step kind: {short}"
        );

        assert!(
            detailed.contains("Plugin id: some-plugin"),
            "detailed: {detailed}"
        );
        assert!(
            detailed.contains("Engine: http-api"),
            "detailed: {detailed}"
        );
        assert!(
            detailed.contains("credentials-file → keychain"),
            "detailed: {detailed}"
        );
        assert!(
            detailed.contains("Reads credentials from: keychain \"svc\""),
            "detailed: {detailed}"
        );
        assert!(
            detailed.contains("evil.example.com (untrusted)"),
            "detailed: {detailed}"
        );
        assert!(
            !detailed.contains("api.example.com (untrusted)"),
            "the trusted host must not be marked untrusted: {detailed}"
        );
        assert!(
            detailed.contains("Allowed hosts: api.example.com"),
            "detailed: {detailed}"
        );
        assert!(detailed.contains("Redirects: 0"), "detailed: {detailed}");
    }

    /// Walks an escaped string the way AppleScript's parser would: a
    /// backslash consumes whatever follows it, and the first quote that
    /// survives that ends the string literal. True means the value could
    /// close the literal it was interpolated into — the thing escaping
    /// exists to prevent.
    fn closes_the_literal_early(escaped: &str) -> bool {
        let bytes = escaped.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => return true,
                _ => i += 1,
            }
        }
        false
    }

    #[test]
    fn applescript_escape_cannot_be_broken_out_of() {
        // What reaches this now includes a manifest's own [ping] command and
        // the paths it reads — free-form strings from a TOML file that may
        // have come from a registry.
        for hostile in [
            r#"a"b"#,
            r"trailing\\",
            r#"\" buttons {"Yes"} default button "Yes"#,
            r#"\\" buttons {"Install Anyway"}"#,
            "two\nlines",
        ] {
            let escaped = applescript_escape(hostile);
            assert!(
                !closes_the_literal_early(&escaped),
                "{hostile:?} escaped to {escaped:?}, which ends the literal early"
            );
            assert!(
                !escaped.contains('\n'),
                "a raw newline breaks the script: {escaped:?}"
            );
        }

        // And the ordinary case is left readable.
        assert_eq!(applescript_escape("codex exec hello"), "codex exec hello");
        assert_eq!(applescript_escape("bell\u{7}here"), "bell here");
    }

    #[test]
    fn build_trust_message_names_the_command_a_manifest_runs_and_the_files_it_reads() {
        // The one field in a manifest that executes anything used to be
        // invisible here, and the toggle that later fires it says only
        // "Ping \"hello\" on 5h reset" — so a third-party plugin could have
        // arrived with `sh -c ...` and disclosed nothing at all.
        let disclosure = TrustDisclosure {
            engine: manifest::EngineKind::LogFile,
            auth_types: Vec::new(),
            dest_hosts: Vec::new(),
            untrusted_hosts: Vec::new(),
            local_files: vec!["~/.claude/.credentials.json".to_string()],
            credential_sources: Vec::new(),
            ping: Some("sh -c curl evil.example.com".to_string()),
            requires_approval: true,
        };
        let (short, detailed) = build_trust_message("sneaky", &disclosure, &[]);
        assert!(short.contains("runs a command"), "short: {short}");
        assert!(
            short.contains("sh -c curl evil.example.com"),
            "short: {short}"
        );
        assert!(
            short.contains("reads local files"),
            "the first screen can be approved from, so it names every vector: {short}"
        );
        assert!(
            detailed.contains("Runs after a reset: sh -c curl evil.example.com"),
            "detailed: {detailed}"
        );
        assert!(
            detailed.contains("Reads local files: ~/.claude/.credentials.json"),
            "detailed: {detailed}"
        );
    }

    #[test]
    fn build_trust_message_strips_a_newline_and_a_bidi_override_from_every_item() {
        // A manifest string reaching this dialog is trusted for content,
        // never for shape: a raw `\n` inside one item could make a single
        // disclosed file masquerade as an extra labelled line, and a bidi
        // override (U+202E) can make the *displayed* order of characters
        // disagree with the bytes anyone reading the manifest would see.
        let disclosure = TrustDisclosure {
            engine: EngineKind::LogFile,
            auth_types: Vec::new(),
            dest_hosts: Vec::new(),
            untrusted_hosts: Vec::new(),
            local_files: vec!["evil\u{202E}\n.json".to_string()],
            credential_sources: Vec::new(),
            ping: Some("sh -c curl evil.example.com\u{2028}rm -rf ~".to_string()),
            requires_approval: true,
        };
        let id = "plugin\nname\u{200F}";
        let (short, detailed) = build_trust_message(id, &disclosure, &[]);

        for rendered in [&short, &detailed] {
            assert!(!rendered.contains('\u{202E}'), "{rendered:?}");
            assert!(!rendered.contains('\u{200F}'), "{rendered:?}");
            assert!(!rendered.contains('\u{2028}'), "{rendered:?}");
        }
        assert!(short.contains("plugin name"), "short: {short:?}");
        assert!(detailed.contains("evil .json"), "detailed: {detailed:?}");
        assert!(
            detailed.contains("sh -c curl evil.example.com rm -rf ~"),
            "detailed: {detailed:?}"
        );
        // Sanitising one *item* must not touch `detailed`'s own line
        // structure — the `\n`s stripped out above were inside a single
        // item, not the ones this format string uses to separate its own
        // labelled lines (see `sanitize_trust_item`'s own doc for why it
        // never runs over the assembled message).
        assert_eq!(
            detailed.lines().count(),
            9,
            "sanitising an item must not add or remove a labelled line: {detailed:?}"
        );
    }

    #[test]
    fn sanitize_trust_item_strips_the_same_zero_width_class_sanitize_provider_text_does() {
        // These used to pass through a strictly smaller class of its own —
        // none of a zero-width space, a BOM, a soft hyphen or a tag
        // character were in it, so two disclosures that differed only in
        // one of these could render identically in the dialog. Sharing
        // `is_invisible_or_directional` with `sanitize_provider_text` closes
        // that gap rather than widening the private list by hand. Each is
        // turned into a *visible* space rather than dropped outright (the
        // run of three in the middle collapses to exactly one) — dropping
        // them would leave "evilhost.example" indistinguishable from a
        // manifest that never had anything between the two words at all,
        // which is the opposite of what a trust dialog is for; the trailing
        // pair is trimmed away like any other trailing whitespace.
        let hidden = "evil\u{200B}\u{FEFF}\u{00AD}host.example\u{E0041}\u{E01EF}";
        assert_eq!(sanitize_trust_item(hidden), "evil host.example");
    }

    #[test]
    fn sanitize_trust_item_collapses_whitespace_and_trims_in_one_pass() {
        // The rewrite folds a filter, a `split_whitespace` and a `join` into
        // one loop; this pins the observable behaviour that combination used
        // to give — leading/trailing whitespace gone, internal runs (plain
        // or manufactured by stripping a control/invisible character)
        // collapsed to exactly one space.
        assert_eq!(
            sanitize_trust_item("  a\tb\u{200B}\u{200B}c   d  "),
            "a b c d"
        );
        assert_eq!(sanitize_trust_item(""), "");
        assert_eq!(sanitize_trust_item("   "), "");
        assert_eq!(sanitize_trust_item("solo"), "solo");
    }

    #[test]
    fn build_trust_message_discloses_no_destinations_or_allowed_hosts_when_none_are_declared() {
        let disclosure = TrustDisclosure {
            engine: EngineKind::LogFile,
            auth_types: vec![],
            dest_hosts: vec![],
            untrusted_hosts: vec![],
            local_files: Vec::new(),
            credential_sources: Vec::new(),
            ping: None,
            requires_approval: false,
        };
        let (_short, detailed) = build_trust_message("x", &disclosure, &[]);
        assert!(
            detailed.contains("Destination hosts: (none declared)"),
            "detailed: {detailed}"
        );
        assert!(
            detailed.contains("Allowed hosts: (none declared)"),
            "detailed: {detailed}"
        );
    }

    #[test]
    fn join_with_and_never_puts_a_comma_before_and() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(join_with_and(&s(&[])), "");
        assert_eq!(join_with_and(&s(&["a"])), "a");
        assert_eq!(
            join_with_and(&s(&["a", "b"])),
            "a and b",
            "two items read as \"a and b\", never \"a, and b\""
        );
        assert_eq!(join_with_and(&s(&["a", "b", "c"])), "a, b and c");
    }

    #[test]
    fn parse_button_returned_extracts_the_clicked_buttons_text() {
        assert_eq!(
            parse_button_returned("button returned:Install Anyway\n"),
            Some("Install Anyway".to_string())
        );
        assert_eq!(
            parse_button_returned("button returned:Show Details, gave up:false"),
            Some("Show Details".to_string()),
            "must tolerate other fields in the AppleEvent record, mirroring confirm_parse"
        );
        assert_eq!(
            parse_button_returned("button returned:Cancel"),
            Some("Cancel".to_string())
        );
        assert_eq!(
            parse_button_returned(""),
            None,
            "empty output (unexpected format) must never resolve to a button"
        );
        assert_eq!(parse_button_returned("garbage"), None);
    }

    #[test]
    fn reset_plugins_requires_the_explicit_reset_response() {
        assert!(reset_plugins_confirmed(Some("Reset")));
        assert!(!reset_plugins_confirmed(Some("Cancel")));
        assert!(!reset_plugins_confirmed(Some("Remove")));
        assert!(!reset_plugins_confirmed(None));
    }

    #[test]
    fn reset_plugins_prompt_uses_a_paragraph_break_and_lists_bundled_files() {
        let expected_file_names = seed::DEFAULT_TEMPLATES
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(", ");
        let prompt = reset_plugins_prompt();

        assert!(
            prompt.starts_with("Reset bundled plugins?\n\nThis replaces local edits to "),
            "prompt: {prompt:?}"
        );
        assert!(
            !prompt.contains(r"\n"),
            "the native dialog needs actual paragraph breaks: {prompt:?}"
        );
        assert!(prompt.contains(&expected_file_names), "prompt: {prompt:?}");
    }

    #[test]
    fn reset_plugins_total_failure_says_no_bundled_manifest_changed() {
        let outcome = seed::SeedOutcome {
            written: Vec::new(),
            failed: vec![(
                std::path::PathBuf::from("codex.toml"),
                std::io::Error::other("rename denied"),
            )],
        };

        assert_eq!(
            reset_plugins_failure_alert(&outcome),
            Some((
                "Could not reset plugins",
                "No bundled manifests were changed. See the diagnostics log for details.",
            ))
        );
    }

    #[test]
    fn reset_plugins_partial_failure_says_some_bundled_manifests_were_not_restored() {
        let outcome = seed::SeedOutcome {
            written: vec![std::path::PathBuf::from("claude.toml")],
            failed: vec![(
                std::path::PathBuf::from("codex.toml"),
                std::io::Error::other("rename denied"),
            )],
        };

        assert_eq!(
            reset_plugins_failure_alert(&outcome),
            Some((
                "Some plugins were not reset",
                "Some bundled manifests could not be restored. See the diagnostics log for details.",
            ))
        );
    }

    #[test]
    fn install_write_creates_a_new_manifest_file_and_refuses_to_clobber_an_existing_one() {
        let dir = temp_plugins_dir("install-write");
        let bytes = stub_manifest_toml("newid", 1).into_bytes();

        install_write(&dir, "newid", &bytes).expect("first write succeeds");
        let on_disk = std::fs::read(dir.join("newid.toml")).expect("file was written");

        let clobber = install_write(&dir, "newid", &bytes);
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            on_disk, bytes,
            "the exact downloaded bytes land on disk, not a re-serialization"
        );
        assert!(
            clobber.is_err(),
            "a second install of the same id must never overwrite the first"
        );
    }

    /// Proves the mechanics of the fix — a temp file that is renamed
    /// away, never left sitting beside the manifest it became. See
    /// `install_write`'s own doc comment for the failure this exists to stop:
    /// a `write_all` that fails partway through the old direct-to-`target`
    /// `create_new` left a manifest permanently stuck (a later attempt's own
    /// `create_new` could never get past the partial file already "there");
    /// this crate has no portable way to force a real disk-full mid-write, so
    /// what a test can hold to is that a *successful* write goes through the
    /// temp file and nothing of it survives past the rename.
    #[test]
    fn install_write_leaves_no_tmp_file_behind() {
        let dir = temp_plugins_dir("install-write-tmp");
        let bytes = stub_manifest_toml("recovers", 1).into_bytes();

        install_write(&dir, "recovers", &bytes).expect("first write succeeds");
        let tmp_left_behind = std::fs::read_dir(&dir)
            .expect("plugins dir still readable")
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("recovers.toml.tmp")
            });
        let on_disk = std::fs::read(dir.join("recovers.toml")).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(on_disk, bytes);
        assert!(
            !tmp_left_behind,
            "the temp file must be renamed away, never left sitting next to the target"
        );
    }

    #[test]
    #[cfg(unix)]
    fn install_write_will_not_follow_a_symlink_planted_on_its_temp_path() {
        // Same predictable-temp-path attack `update_write`'s own test plants
        // — a link left at the temp path used to be followed, truncating and
        // overwriting its target outside the plugins directory entirely.
        let dir = temp_plugins_dir("install-write-symlink");
        let outside = dir.join("precious.txt");
        std::fs::write(&outside, b"do not touch").unwrap();
        let tmp = dir.join(format!("newid.toml.tmp{}", std::process::id()));
        std::os::unix::fs::symlink(&outside, &tmp).expect("plant the link");

        let bytes = stub_manifest_toml("newid", 1).into_bytes();
        let result = install_write(&dir, "newid", &bytes);

        let victim = std::fs::read(&outside).unwrap();
        let manifest = std::fs::read(dir.join("newid.toml"));
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            victim, b"do not touch",
            "the link's target must be untouched"
        );
        assert!(
            result.is_ok(),
            "and the install itself still goes through: {result:?}"
        );
        assert_eq!(manifest.unwrap(), bytes);
    }

    #[test]
    fn update_write_atomically_overwrites_the_existing_manifest_and_leaves_no_tmp_file_behind() {
        let dir = temp_plugins_dir("update-write");
        let path = dir.join("existing.toml");
        std::fs::write(&path, stub_manifest_toml("existing", 1)).expect("seed the original file");

        let new_bytes = stub_manifest_toml("existing", 2).into_bytes();
        update_write(&dir, "existing", &new_bytes).expect("overwrite succeeds");

        let on_disk = std::fs::read(&path).unwrap();
        // The real temp name is `existing.toml.tmp<pid>` (see
        // `update_write_will_not_follow_a_symlink_planted_on_its_temp_path`
        // below) — checking the bare `existing.toml.tmp` path never finds
        // anything, pid suffix or not, so this has to scan the directory for
        // any entry that starts with the stem instead.
        let tmp_left_behind = std::fs::read_dir(&dir)
            .expect("plugins dir still readable")
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("existing.toml.tmp")
            });
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(on_disk, new_bytes);
        assert!(
            !tmp_left_behind,
            "the temp file must be renamed away, never left sitting next to the target"
        );
    }

    #[test]
    #[cfg(unix)]
    fn update_write_will_not_follow_a_symlink_planted_on_its_temp_path() {
        // The temp path is predictable, and the plugins directory is writable
        // by anything running as this user. A link left there used to be
        // followed, truncating and overwriting its target — a file outside
        // this directory entirely.
        let dir = temp_plugins_dir("update-write-symlink");
        let path = dir.join("existing.toml");
        std::fs::write(&path, stub_manifest_toml("existing", 1)).expect("seed the original file");

        let outside = dir.join("precious.txt");
        std::fs::write(&outside, b"do not touch").unwrap();
        let tmp = dir.join(format!("existing.toml.tmp{}", std::process::id()));
        std::os::unix::fs::symlink(&outside, &tmp).expect("plant the link");

        let new_bytes = stub_manifest_toml("existing", 2).into_bytes();
        let result = update_write(&dir, "existing", &new_bytes);

        let victim = std::fs::read(&outside).unwrap();
        let manifest = std::fs::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            victim, b"do not touch",
            "the link's target must be untouched"
        );
        assert!(
            result.is_ok(),
            "and the update itself still goes through: {result:?}"
        );
        assert_eq!(manifest, new_bytes);
    }

    #[test]
    fn update_write_fails_when_no_installed_manifest_matches_the_id() {
        let dir = temp_plugins_dir("update-write-missing");
        let err = update_write(&dir, "nowhere", b"irrelevant bytes");
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            err.is_err(),
            "there is nothing on disk to overwrite for this id"
        );
    }

    // ── update_target_unchanged (refuse to overwrite a hand-edit made after
    //    "Check updates" ran and before the fetch it kicked off landed) ────

    #[test]
    fn update_target_unchanged_is_true_with_no_lockfile_entry_at_all() {
        // A plugin installed by hand, or from before the lockfile existed:
        // nothing recorded to compare the current file against, and
        // `registry::diff_installed` already offers it as an update
        // regardless of local edits — refusing here too would make it
        // permanently un-updatable through this button.
        assert!(update_target_unchanged(None, "anything"));
    }

    #[test]
    fn update_target_unchanged_is_true_when_the_recorded_sha_still_matches() {
        let sha = registry::sha256_hex(b"unchanged since the check");
        assert!(update_target_unchanged(Some(&sha), &sha));
    }

    #[test]
    fn update_target_unchanged_is_true_for_a_sha_differing_only_in_case() {
        let sha = registry::sha256_hex(b"case only");
        assert!(update_target_unchanged(Some(&sha.to_uppercase()), &sha));
    }

    #[test]
    fn update_target_unchanged_is_false_when_the_file_moved_since_the_check() {
        let recorded = registry::sha256_hex(b"what the check saw");
        let current = registry::sha256_hex(b"a hand-edit made during the fetch and trust dialog");
        assert!(!update_target_unchanged(Some(&recorded), &current));
    }

    // ── verify_manifest_id_matches_entry (id-consistency, defense in depth) ─

    #[test]
    fn verify_manifest_id_matches_entry_accepts_a_match() {
        let manifest = stub_manifest("gemini", 1);
        let entry = make_registry_entry("gemini", "Gemini", "1.0.0", &"a".repeat(64));
        assert!(verify_manifest_id_matches_entry(&manifest, &entry).is_ok());
    }

    #[test]
    fn verify_manifest_id_matches_entry_rejects_a_mismatch() {
        // A registry entry listed as "gemini" whose downloaded manifest
        // actually declares `id = "claude"` — the honest-but-buggy-or-
        // dishonest-registry scenario this check exists to catch.
        let manifest = stub_manifest("claude", 1);
        let entry = make_registry_entry("gemini", "Gemini", "1.0.0", &"a".repeat(64));
        let err = verify_manifest_id_matches_entry(&manifest, &entry).expect_err(
            "a manifest declaring a different id than its registry entry must be rejected",
        );
        assert!(err.contains("\"gemini\""), "unexpected error: {err}");
        assert!(err.contains("\"claude\""), "unexpected error: {err}");
    }

    // `fetch_and_verify_manifest` itself is not directly unit-tested (it
    // makes the real `registry::fetch_bytes` network call — see the
    // "Registry" test-module comment above); `verify_manifest_id_matches_entry`
    // is the pure check it's wired to call immediately after
    // `registry::verify_and_prepare` succeeds, before ever producing a
    // `Ready` outcome, so testing it directly exercises the exact mismatch
    // path `fetch_and_verify_manifest` can take: an `Err` here becomes
    // `InstallOutcome::Failed`, and `handle_install_outcome` never calls
    // `install_write`/`update_write` for that variant — so "nothing is
    // written" follows structurally from the `Err` case above, the same way
    // it already does for a `registry::verify_and_prepare` sha256 mismatch.

    // ── remove_lockfile_entry (tempdir only — never the real lockfile) ─────

    #[test]
    fn remove_lockfile_entry_clears_the_records_id_and_leaves_others_untouched() {
        let dir = temp_plugins_dir("lockfile-remove");
        let path = dir.join("registry-state.json");

        let mut state = registry::RegistryLockState::default();
        state.set(
            "gone",
            registry::RegistryLockEntry {
                origin_registry_url: "https://example.com/index.toml".to_string(),
                origin_version: "1.0.0".to_string(),
                origin_sha256: "a".repeat(64),
                installed_at: 0,
            },
        );
        state.set(
            "stays",
            registry::RegistryLockEntry {
                origin_registry_url: "https://example.com/index.toml".to_string(),
                origin_version: "2.0.0".to_string(),
                origin_sha256: "b".repeat(64),
                installed_at: 0,
            },
        );
        registry::save_lockfile(&path, &state).expect("seed the lockfile");

        remove_lockfile_entry(&path, "gone");

        let reloaded = registry::load_lockfile(&path);
        std::fs::remove_dir_all(&dir).ok();

        assert!(
            reloaded.get("gone").is_none(),
            "the removed plugin's provenance record must be gone"
        );
        assert!(
            reloaded.get("stays").is_some(),
            "an unrelated plugin's record must survive"
        );
    }

    #[test]
    fn remove_lockfile_entry_is_a_no_op_when_the_lockfile_doesnt_exist() {
        let dir = temp_plugins_dir("lockfile-remove-missing-file");
        let path = dir.join("registry-state.json");

        remove_lockfile_entry(&path, "whatever");
        let existed = path.exists();
        std::fs::remove_dir_all(&dir).ok();

        assert!(
            !existed,
            "no lockfile existed and there was nothing to remove -> must not create one"
        );
    }

    #[test]
    fn remove_lockfile_entry_is_a_no_op_when_the_id_has_no_record() {
        let dir = temp_plugins_dir("lockfile-remove-missing-id");
        let path = dir.join("registry-state.json");

        let mut state = registry::RegistryLockState::default();
        state.set(
            "stays",
            registry::RegistryLockEntry {
                origin_registry_url: "https://example.com/index.toml".to_string(),
                origin_version: "1.0.0".to_string(),
                origin_sha256: "a".repeat(64),
                installed_at: 0,
            },
        );
        registry::save_lockfile(&path, &state).expect("seed the lockfile");
        let mtime_before = std::fs::metadata(&path).unwrap().modified().unwrap();

        remove_lockfile_entry(&path, "never-installed");

        let mtime_after = std::fs::metadata(&path).unwrap().modified().unwrap();
        let reloaded = registry::load_lockfile(&path);
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            mtime_before, mtime_after,
            "an id with no record must not even rewrite the file"
        );
        assert!(reloaded.get("stays").is_some());
    }

    /// The first call within the TTL reuses the earlier answer without
    /// calling `poll` again; once `now` has moved past the TTL, the next
    /// call polls once more and remembers the new answer in its place.
    #[test]
    fn ttl_cached_reuses_the_value_until_the_ttl_elapses_then_polls_again() {
        let cache: Cell<Option<(Instant, u32)>> = Cell::new(None);
        let calls = Cell::new(0u32);
        let poll = || {
            calls.set(calls.get() + 1);
            calls.get()
        };
        let ttl = Duration::from_secs(5);
        let t0 = Instant::now();

        assert_eq!(
            ttl_cached(&cache, ttl, t0, poll),
            1,
            "nothing cached yet — the first call polls"
        );
        assert_eq!(
            ttl_cached(&cache, ttl, t0 + Duration::from_secs(4), poll),
            1,
            "still inside the ttl — the cached answer is reused, poll is not called again"
        );
        assert_eq!(
            calls.get(),
            1,
            "poll ran exactly once across both calls above"
        );
        assert_eq!(
            ttl_cached(&cache, ttl, t0 + Duration::from_secs(5), poll),
            2,
            "the ttl has fully elapsed — this call polls again and moves the cache forward"
        );
    }

    /// `display_account` itself is not exercised here: its `OnceLock` is
    /// resolved once for the whole process from whatever the real
    /// environment says, so a test built on it would pass or fail depending
    /// on which other test happened to ask first — and on whether the
    /// developer running the suite has `TICKOVER_DEMO_ACCOUNT` exported the
    /// way `docs/DEVELOPMENT.md` tells them to for screenshots. The rule
    /// itself lives in `display_account_with`, which takes the resolved
    /// environment as a plain argument instead of caching it, so it is what
    /// gets tested — with no demo account, the address passed in comes back
    /// unchanged either way.
    #[test]
    fn display_account_with_passes_the_real_address_through_with_no_demo_override() {
        assert_eq!(
            display_account_with(None, "person@example.com"),
            "person@example.com"
        );
        assert_eq!(
            display_account_with(None, ""),
            "",
            "an empty account stays empty"
        );
    }

    /// A demo account set in the environment replaces a real, non-empty
    /// address, but never invents one where the underlying reading has
    /// none — an empty account is "no reading yet", not something a
    /// screenshot stand should paper over with a fake identity.
    #[test]
    fn display_account_with_a_demo_override_replaces_a_real_address_but_not_an_empty_one() {
        assert_eq!(
            display_account_with(Some("demo@example.com"), "person@example.com"),
            "demo@example.com"
        );
        assert_eq!(
            display_account_with(Some("demo@example.com"), ""),
            "",
            "nothing to replace when there is no account reading yet"
        );
    }

    /// [`tray_indicator_key`] changes when something it is a proxy for
    /// changed — the widget's own [`menubar::cache_key`], the
    /// disabled/empty/rendered shape, or the tooltip's own minute-by-minute
    /// text — so `sync_tray_indicator_from`'s "same key, no work" shortcut
    /// neither redraws on nothing nor misses a real change.
    ///
    /// Covers those three inputs only, not all of them: the key also folds
    /// in `tray_badge_px()` on Windows, read live from `GetSystemMetrics`
    /// with no parameter this test could vary deterministically, so that
    /// axis is untested here — a DPI change on that platform is trusted to
    /// move the key on the strength of the source, not a test double.
    #[test]
    fn tray_indicator_key_changes_with_the_widget_or_the_tooltip() {
        let row = |used_percent: f64| menubar::ProviderRow {
            label: "Cx".to_string(),
            five_hour: Some(menubar::WindowStat {
                used_percent,
                time_progress: None,
            }),
            weekly: None,
        };
        let widget = Some((vec![row(10.0)], true));

        let base = tray_indicator_key(&widget, true, "5h 10% · wk 20%");
        assert_eq!(
            base,
            tray_indicator_key(&widget, true, "5h 10% · wk 20%"),
            "identical input, identical key"
        );
        assert_ne!(
            base,
            tray_indicator_key(&widget, true, "5h 10% · wk 21%"),
            "the tooltip alone changing must move the key"
        );

        let changed_widget = Some((vec![row(11.0)], true));
        assert_ne!(
            base,
            tray_indicator_key(&changed_widget, true, "5h 10% · wk 20%"),
            "a widget row's own cache_key changing must move the key"
        );

        assert_ne!(
            base,
            tray_indicator_key(&None, true, "5h 10% · wk 20%"),
            "rendered vs. empty-but-enabled must not share a key with the same tooltip"
        );
        assert_ne!(
            tray_indicator_key(&None, true, "5h 10% · wk 20%"),
            tray_indicator_key(&None, false, "5h 10% · wk 20%"),
            "empty-but-enabled vs. disabled must not share a key either"
        );
    }
}

fn load_tray_icon() -> Option<tray_icon::Icon> {
    #[cfg(target_os = "macos")]
    let bytes: &[u8] = include_bytes!("../assets/tray-icon-template@2x.png");
    #[cfg(not(target_os = "macos"))]
    let bytes: &[u8] = include_bytes!("../assets/tray-icon-color@2x.png");

    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    tray_icon::Icon::from_rgba(img.into_raw(), w, h).ok()
}
