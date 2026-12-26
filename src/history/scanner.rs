//! Resumable incremental scanning of provider history trees.
//!
//! Separate machinery from the quota walk (`engine_logfile`) on purpose:
//! quota reads the newest handful of matching files under a hard byte
//! budget, while history needs *everything, eventually* — so this scanner
//! is resumable instead of bounded. Each file's
//! [`FileState`](crate::history::store::FileState) remembers
//! how far it was consumed (`cursor`), and a scan only ever reads forward
//! of it. The wall-clock budget and per-file byte cap stop a pass partway
//! (`partial`), and the next pass resumes where the last one stopped rather
//! than starting over. The byte cap prevents one giant transcript from
//! monopolising a tick while still making its forward progress observable.
//!
//! Two correctness rules hold for every format:
//!
//! * **Provider files are read-only.** Nothing here writes, truncates,
//!   renames or quarantines anything under a provider's root — all state
//!   lives in [`HistoryStore`]'s own directory.
//! * **Symlinks are not followed.** `walkdir` does not descend through
//!   them by default and files are re-checked as regular files before any
//!   byte is read.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Datelike;

use crate::history::formats::HistoryExtractor;
use crate::history::store::{DayLine, HistoryStore};

/// How long one scan pass may run before it yields with `partial` set.
/// Generous enough that a warm pass (all files unchanged) always finishes;
/// only cold scans of large corpora ever slice.
pub const SCAN_WALL_BUDGET: Duration = Duration::from_millis(2000);

/// One file's read is capped per pass, so a multi-GB transcript cannot
/// hold a scan hostage; the remainder is picked up by later passes.
pub const PER_FILE_BYTE_CAP: u64 = 32 * 1024 * 1024;

/// How many files one root can have tracked at once. [`collect`] sorts by
/// mtime and keeps the newest; past this count, the oldest files are not
/// tracked this run at all, not merely deferred to a later pass.
pub const MAX_TRACKED_FILES: usize = 50_000;

/// What a scan pass did — the observability `stats` reports.
#[derive(Debug, Default)]
pub struct ScanOutcome {
    /// Matching files found under the root.
    pub files_seen: usize,
    /// Files actually read this pass.
    pub files_scanned: usize,
    /// New bytes consumed across all files — the growth of the file's
    /// cursor since the pass began (`extraction.cursor - resume_from`).
    /// For SQLite that cursor is 0-or-size, not a byte count (see
    /// [`crate::history::formats::HistoryExtractor::extract`]), so this
    /// figure tracks the file's own byte growth, not how many rows were
    /// actually new: a first scan reports the whole size, a later pass
    /// that only reopened for a WAL-only write can report zero even
    /// though it read genuinely new rows.
    pub bytes_read: u64,
    /// Records accepted after dedup.
    pub records: usize,
    /// Lines that looked like usage but failed to parse.
    pub skipped_unparsed: u64,
    /// Files matched by `glob` under `root` but claimed by a *live*
    /// competitor — a different, still-enabled manifest whose walk
    /// reached this same path first (an overlapping root, not a shipped
    /// configuration). Without this, such a file reads as a permanent
    /// zero with no visible cause: it never contributes to `records`,
    /// never counts against `skipped_unparsed`, and never sets `partial`.
    pub claimed_by_another: usize,
    /// `true` when the wall-clock budget stopped the pass early, or a
    /// byte-linear JSONL extraction consumed its per-file cap and advanced
    /// without reaching EOF. The caller should schedule another pass soon,
    /// not treat either case as done.
    pub partial: bool,
}

/// A candidate file's `stat` identity, refreshed each pass.
struct FileSig {
    path: PathBuf,
    size: u64,
    mtime: i64,
}

/// Walk `root` for files matching `glob` (basename, `*` wildcards — the
/// same matcher `engine_logfile` uses) and extract new usage into `store`.
///
/// `provider` is the manifest id stamped onto every record's bucket.
/// `known` is every manifest id the registry has — not only the ones
/// enabled this run — used only to tell a live claim on a path from a
/// stale one: an owner still in `known` keeps its claim even while
/// disabled, and only an id that has actually been removed or renamed
/// gives it up. Returns early with `partial` once `deadline` passes.
pub fn scan_root(
    store: &mut HistoryStore,
    provider: &str,
    root: &Path,
    glob: &str,
    extractor: &dyn HistoryExtractor,
    deadline: Instant,
    known: &std::collections::HashSet<&str>,
) -> ScanOutcome {
    let mut outcome = ScanOutcome::default();
    let files = collect(root, glob);
    outcome.files_seen = files.len();

    // Buckets accumulate per file and flush once the file's extraction
    // succeeds — a failed append leaves the cursor unmoved so the bytes
    // are retried next pass rather than silently lost.
    let mut buckets: Vec<DayLine> = Vec::new();

    for sig in files {
        if Instant::now() >= deadline {
            outcome.partial = true;
            break;
        }
        let key = sig.path.to_string_lossy().into_owned();
        // WAL-mode SQLite writes land in `<path>-wal` while the `.db`'s
        // own signature stays frozen until a checkpoint — a live
        // conversation would look "unchanged" forever without it.
        let wal_now = if extractor.watches_wal() {
            wal_sig(&sig.path)
        } else {
            (0, 0, 0)
        };

        // A path is keyed by itself alone, so the cursor belongs to
        // whichever provider claimed it first — no shipped pair of roots
        // overlaps, but a user's own manifest, or an unset
        // `CLAUDE_CONFIG_DIR` resolving to the current directory, can hand
        // the same path to a second provider's walk. Once claimed, a path
        // stays claimed against a *live* competitor: flipping `provider`
        // to whoever scanned it last would attribute the file's already-
        // counted usage and drift to the newcomer, and the cursor the two
        // would share already sits wherever the owner left it, so the
        // newcomer could only ever read the tail the owner already read.
        // "Live" is judged against `known` — every manifest id the
        // registry has, not merely the ones enabled this run: a provider
        // a user merely toggled off for one tick is still a live
        // competitor and keeps its claim, so that re-enabling it later
        // hands the file straight back rather than finding some other
        // provider quietly took it over the one run it was off. Only an
        // owner that is not in `known` at all — a manifest actually
        // removed or renamed — is stale enough to give up, since nothing
        // else will ever revisit its stamp. An empty stored provider
        // predates the field and is simply claimed on first sight, the
        // same as a stale one. Read-checked first: a mutable handout
        // dirties `state` unconditionally (see `file_state_mut`'s own
        // doc), and this runs for every file on every pass — a file whose
        // provider already matches (every unchanged file, every pass
        // after the first) must not force a `state.json` rewrite just for
        // having been looked at. A file not yet in `state.files` at all
        // needs nothing here either — `begin_file` below stamps it
        // correctly the moment it exists.
        match store.file_state(&sig.path).map(|st| st.provider.clone()) {
            Some(owner) if owner.is_empty() || !known.contains(owner.as_str()) => {
                if let Some(st) = store.file_state_mut(&sig.path) {
                    st.provider = provider.to_string();
                }
            }
            Some(owner) if owner != provider => {
                outcome.claimed_by_another += 1;
                continue; // claimed by a live (or merely disabled) competitor
            }
            _ => {}
        }

        // Decide what this file needs. Three answers: nothing (unchanged),
        // rescan (rewritten — gen bumps, its old buckets stop counting),
        // or resume (appended — read from cursor).
        match store.file_state(&sig.path) {
            Some(st)
                if st.mtime == sig.mtime
                    && st.size == sig.size
                    && st.cursor >= sig.size
                    && wal_now == stored_wal_sig(st) =>
            {
                continue; // unchanged since last pass — one stat was the whole cost
            }
            Some(_) => {
                // Changed. A smaller size, or a different prefix digest,
                // means rewrite rather than append. The digest covers the
                // span it was computed over (`digest_len`), so an append to
                // a small file verifies against the old span rather than
                // re-digesting the grown tail.
                let st_cursor = store.file_state(&sig.path).map_or(0, |s| s.cursor);
                let span = store
                    .file_state(&sig.path)
                    .map_or(0, |s| s.digest_len.min(s.size));
                let shrunk = sig.size < st_cursor || sig.size < span;
                let digest = HistoryStore::prefix_digest(&sig.path, span);
                let rewritten = match (shrunk, store.file_state(&sig.path)) {
                    (true, _) => true,
                    (_, Some(st)) => digest.as_deref() != Some(st.digest.as_str()),
                    (_, None) => false,
                };
                if rewritten {
                    // The digest stored with the reset must cover the
                    // *new* span — the one just compared was over the
                    // old file's prefix.
                    let new_span = sig.size.min(crate::history::store::PREFIX_BYTES as u64);
                    let fresh_digest =
                        HistoryStore::prefix_digest(&sig.path, new_span).unwrap_or_default();
                    // The file's global-ring ownership dies with the old
                    // generation — otherwise pass 2+ of a large rescan
                    // (resume_from > 0) would skip every re-derived record
                    // as a "ring-evicted repeat".
                    store.release_owned(&key);
                    store.rewrite_file(&sig.path, fresh_digest, sig.size, sig.mtime);
                } else if let Some(st) = store.file_state_mut(&sig.path) {
                    st.size = sig.size;
                    st.mtime = sig.mtime;
                }
            }
            None => {
                // No tracked state — either the file is genuinely new, or
                // its state was dropped without its day lines dying (a
                // manifest edit narrowing a root leaves it unreachable but
                // no longer pruned; `prune_missing_files` only drops a
                // confirmed deletion) and it is only now being
                // rediscovered. Either way a new
                // life begins for it at generation 0, cursor 0: exactly
                // when any ownership it held in a previous life goes
                // stale. Releasing it here, rather than at the prune, is
                // what keeps a merely-pruned-but-not-yet-rescanned file
                // still blocking the same id in a second file (its day
                // lines are still live) while still letting *this* file's
                // own from-origin rescan recount everything it once owned
                // — a rescan spanning several passes resumes mid-file on
                // its later ones, and stale self-ownership there would
                // read the file's own not-yet-re-seen ids as evicted
                // repeats and skip them, right as the rescan's completing
                // pass seals over the old lines that held them. A file
                // that never owned anything here (the ordinary case: most
                // discoveries are of files that never emitted a
                // ring-eligible id) costs nothing extra to ask.
                store.release_owned(&key);
                let span = (sig.size).min(crate::history::store::PREFIX_BYTES as u64);
                let digest = HistoryStore::prefix_digest(&sig.path, span).unwrap_or_default();
                store.begin_file(&sig.path, provider, digest, sig.size, sig.mtime);
            }
        }

        // `min(sig.size)`: a cursor past EOF means the file shrank without
        // tripping the rewrite detector — clamping keeps the pass honest
        // (the seal must never claim bytes that aren't there).
        let resume_from = store
            .file_state(&sig.path)
            .map_or(0, |s| s.cursor.min(sig.size));
        let gen = store.file_state(&sig.path).map_or(0, |s| s.gen);
        // Extractors mutate `st.aux` while they read (Codex's cumulative
        // baseline, Grok's session map, Antigravity's row watermark). If the
        // append below fails, those advances must roll back too — otherwise
        // the retry diffs against an already-advanced baseline and the
        // records between are lost silently.
        let aux_backup = store.file_state(&sig.path).map(|s| s.aux.clone());
        // Cloned rather than handed out mutably straight from the store:
        // `extract` can fail partway through, and a `file_state_mut` handout
        // marks `state` dirty and invalidates the liveness cache the moment
        // it is taken — a file that fails to read every pass (a permission
        // error, a lock another process holds) would otherwise force a
        // `state.json` rewrite on every single retry, forever, for a pass
        // that changed nothing. The mutated copy replaces the stored one
        // only once extraction actually succeeds; a failed extraction
        // leaves the store's copy, and `state`, untouched — matching what
        // "cursor unmoved" below already promised.
        let Some(mut st) = store.file_state(&sig.path).cloned() else {
            continue;
        };
        let extraction =
            match extractor.extract(&sig.path, root, &mut st, PER_FILE_BYTE_CAP, deadline) {
                Ok(e) => e,
                Err(_) => continue, // read failure: retry next pass, cursor unmoved
            };
        if let Some(slot) = store.file_state_mut(&sig.path) {
            *slot = st;
        }
        outcome.files_scanned += 1;
        outcome.bytes_read += extraction.cursor.saturating_sub(resume_from);
        outcome.skipped_unparsed += extraction.skipped_unparsed;

        // Fold records into (hour, provider, project, model, session)
        // buckets. Dedup order: this pass's cross-file set first, then the
        // file's own ring — the ring persists across passes, the set does
        // not need to.
        let mut grouped: BTreeMap<(String, String, String, String), DayLine> = BTreeMap::new();
        let mut seen_keys: Vec<(String, [u64; 5])> = Vec::new();
        let mut global_keys: Vec<String> = Vec::new();
        // Records dropped here for a timestamp no bucket key can carry —
        // folded into `skipped_unparsed` below so the drop is counted, not
        // silent.
        let mut bad_timestamps: u64 = 0;
        // Skipped repeats that still prove an id is live — applied as LRU
        // touches after the append succeeds, so an actively re-emitted id
        // can't be evicted while the provider is still writing it.
        let mut touches: Vec<String> = Vec::new();
        // Last usage per dedup key this pass — a repeat inside the same
        // pass diffs against the newest observation, not the first.
        let mut pass_usage: std::collections::HashMap<String, [u64; 5]> =
            std::collections::HashMap::new();
        // Byte range for JSONL; a row-watermark span for SQLite — whatever
        // the extractor reports is what supersession compares.
        let (range_lo, range_hi) = extraction.range.unwrap_or((resume_from, extraction.cursor));
        // A pass that reached the end of its source seals coverage: the
        // cursor/watermark only ever advances past bytes that were
        // appended, so `complete` means every line of this file's bucket —
        // this one plus the live prefix chain — re-derives the whole
        // file. A cap- or deadline-truncated pass re-derived a prefix and
        // must not claim coverage it hasn't emitted.
        let full = extraction.complete;
        // Whether the source carried any records at all — an empty
        // *extraction* can seal stale coverage via a tombstone, but an
        // extraction whose records were all deduped must not: their
        // tokens already live in the lines the seal would kill.
        let source_empty = extraction.records.is_empty();
        for mut rec in extraction.records {
            if rec.provider.is_empty() {
                rec.provider = provider.to_string();
            }
            // A year outside four zero-padded digits formats a bucket key
            // wider or narrower than `"YYYY-MM-DDTHH"` — `parse_bucket_hour`
            // rejects it on every future read, so the tokens would land on
            // disk and then vanish from every total with no visible cause.
            // The JSONL extractors already refuse a timestamp string RFC
            // 3339 can't parse; this is the one path a raw numeric
            // timestamp (Antigravity's protobuf seconds) can still reach.
            if !(0..=9999).contains(&rec.ts.year()) {
                bad_timestamps += 1;
                continue;
            }
            let usage = [
                rec.input,
                rec.output,
                rec.cache_read,
                rec.cache_write,
                rec.thinking,
            ];
            // Whether this record is a re-emission of an already-counted
            // event: its tokens still fold, but it must not add a second
            // message to the bucket.
            let mut is_update = false;
            // Dedup keys are globally meaningful (message ids, turn ids) —
            // checked against this pass's map, the file's persisted ring,
            // *and* the store-wide ring: the same record surfacing in a
            // second file on a later pass (Grok's unified log + session
            // updates overlap exactly that way) is still caught.
            if !rec.dedup_key.is_empty() {
                let prior = pass_usage.get(&rec.dedup_key).copied().or_else(|| {
                    store
                        .file_state(&sig.path)
                        .and_then(|st| st.last_usage(&rec.dedup_key))
                });
                if let Some(old) = prior {
                    // Re-emission of an already-counted event (Claude
                    // streams a message's usage as it grows): count only
                    // the growth. The baseline is the componentwise
                    // high-water mark, not the newest observation — a
                    // regressed reading must not lower it, or the next
                    // partial recovery would emit phantom growth.
                    let delta = [
                        rec.input.saturating_sub(old[0]),
                        rec.output.saturating_sub(old[1]),
                        rec.cache_read.saturating_sub(old[2]),
                        rec.cache_write.saturating_sub(old[3]),
                        rec.thinking.saturating_sub(old[4]),
                    ];
                    let high_water = [
                        old[0].max(rec.input),
                        old[1].max(rec.output),
                        old[2].max(rec.cache_read),
                        old[3].max(rec.cache_write),
                        old[4].max(rec.thinking),
                    ];
                    pass_usage.insert(rec.dedup_key.clone(), high_water);
                    if delta.iter().all(|&d| d == 0) {
                        touches.push(rec.dedup_key.clone());
                        continue;
                    }
                    rec.input = delta[0];
                    rec.output = delta[1];
                    rec.cache_read = delta[2];
                    rec.cache_write = delta[3];
                    rec.thinking = delta[4];
                    is_update = true;
                    seen_keys.push((rec.dedup_key.clone(), high_water));
                } else {
                    // Seen before but the ring holds no usage for it
                    // (pre-field entry or an evicted baseline), or first
                    // seen by a *different* file — a true duplicate either
                    // way. No `pass_usage` insert: the baseline is
                    // unknown, so a later repeat in this pass must skip
                    // again rather than emit a delta priced off this
                    // record. The self-owned exception: a key this file
                    // owns globally but whose ring entry aged out reads as
                    // "re-emission mid-stream" only when the pass resumed
                    // mid-file — a from-origin pass is a rewrite/state-loss
                    // rescan, where the same keys must count again.
                    let ring_evicted_self =
                        resume_from > 0 && store.owns_globally(&key, &rec.dedup_key);
                    if store
                        .file_state(&sig.path)
                        .is_some_and(|st| st.seen(&rec.dedup_key))
                        || store.seen_globally(&key, &rec.dedup_key)
                        || ring_evicted_self
                    {
                        touches.push(rec.dedup_key.clone());
                        continue;
                    }
                    pass_usage.insert(rec.dedup_key.clone(), usage);
                    global_keys.push(rec.dedup_key.clone());
                    seen_keys.push((rec.dedup_key.clone(), usage));
                }
            }
            let hour = rec.ts.format("%Y-%m-%dT%H").to_string();
            let gkey = (
                hour.clone(),
                rec.project.clone(),
                rec.model.clone(),
                rec.session_id.clone(),
            );
            let bucket = grouped.entry(gkey).or_insert_with(|| DayLine {
                v: crate::history::store::SCHEMA_VERSION,
                hour,
                provider: provider.to_string(),
                project: rec.project.clone(),
                model: rec.model.clone(),
                session: rec.session_id.clone(),
                file: key.clone(),
                gen,
                lo: range_lo,
                hi: range_hi,
                full,
                b: 0, // `append_days` stamps the real batch id
                input: 0,
                output: 0,
                cache_read: 0,
                cache_write: 0,
                thinking: 0,
                messages: 0,
            });
            bucket.input += rec.input;
            bucket.output += rec.output;
            bucket.cache_read += rec.cache_read;
            bucket.cache_write += rec.cache_write;
            bucket.thinking += rec.thinking;
            if !is_update {
                bucket.messages += 1;
            }
            outcome.records += 1;
        }
        outcome.skipped_unparsed += bad_timestamps;
        buckets.extend(grouped.into_values());
        if source_empty && full && extraction.skipped_unparsed == 0 {
            // A complete pass over a source with *no records* still owns
            // the coverage claim — without a carrier line the seal never
            // fires and stale lines of this (file, gen) sum forever.
            // The tombstone's own range tiles the prefix chain the same
            // way a bucket line would, so live coverage survives it.
            //
            // The `skipped_unparsed == 0` gate is load-bearing: a source
            // whose every record failed to parse (format drift, a torn
            // giant line, corruption) also yields `source_empty`, but its
            // older lines hold the only copy of that usage — a tombstone
            // there would purge history the pass could not read.
            buckets.push(DayLine {
                v: crate::history::store::SCHEMA_VERSION,
                hour: chrono::Utc::now().format("%Y-%m-%dT%H").to_string(),
                provider: provider.to_string(),
                project: String::new(),
                model: String::new(),
                session: String::new(),
                file: key.clone(),
                gen,
                lo: range_lo,
                hi: range_hi,
                full: true,
                b: 0,
                input: 0,
                output: 0,
                cache_read: 0,
                cache_write: 0,
                thinking: 0,
                messages: 0,
            });
        }
        // Persist buckets *before* moving the cursor: crash between append
        // and commit leaves the old cursor, and the next pass's identical
        // re-append is dropped by `days.jsonl`'s exact-line dedup at load.
        if store.append_days(&buckets).is_err() {
            buckets.clear();
            if let (Some(st), Some(aux)) = (store.file_state_mut(&sig.path), aux_backup) {
                st.aux = aux;
            }
            continue; // cursor stays — bytes are retried next pass
        }
        buckets.clear();
        if let Some(st) = store.file_state_mut(&sig.path) {
            st.cursor = extraction.cursor;
            st.size = sig.size;
            st.mtime = sig.mtime;
            st.skipped_unparsed += extraction.skipped_unparsed + bad_timestamps;
            if extractor.watches_wal() {
                st.aux.insert(
                    "wal".into(),
                    serde_json::json!([wal_now.0, wal_now.1, wal_now.2]),
                );
            }
            for (k, usage) in &seen_keys {
                st.mark_seen(k.clone(), *usage);
            }
            for k in &touches {
                st.touch(k);
            }
        }
        for k in global_keys {
            store.mark_seen_globally(&key, k);
        }
        for k in &touches {
            store.touch_globally(k);
        }
        // A capped byte-linear JSONL read can advance well before the
        // wall-clock deadline. It still needs another pass: without this
        // signal a cold static transcript larger than the cap is left with
        // an unconsumed tail until some unrelated filesystem change wakes
        // it. This is deliberately post-append and post-cursor-advance;
        // failed writes and torn lines make no durable progress. `range`
        // is the semantic boundary: `None` means the extractor's cursor is
        // byte-linear JSONL, while an explicit range belongs to a source
        // with its own non-byte cursor (such as SQLite).
        if extraction.range.is_none()
            && !extraction.complete
            && extraction.cursor > resume_from
            && sig.size.saturating_sub(resume_from) > PER_FILE_BYTE_CAP
        {
            outcome.partial = true;
        }
    }
    outcome
}

/// `(size, mtime-nanos, edge-mix)` of a SQLite `<file>-wal` sibling —
/// `(0, 0, 0)` when no WAL exists, which is also the signature an
/// extractor stores for one. Nanosecond resolution matters: a passive
/// checkpoint can leave the WAL the same size and let the next write land
/// within the same second — a seconds-granular sig would call that
/// "unchanged" and skip live rows. The edge mix covers the residual hole
/// (same size *and* same mtime): the 32-byte header's salts change on
/// every checkpoint reset, and the trailing bytes move with any appended
/// or rewritten frame, so mixing both edges catches what stat cannot.
fn wal_sig(path: &Path) -> (u64, u64, u64) {
    // OsString append — `path.display()` would corrupt non-UTF8 names.
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal = PathBuf::from(wal_os);
    fs::metadata(&wal)
        .ok()
        .map(|m| {
            let edge_mix = fs::File::open(&wal)
                .ok()
                .map(|mut f| {
                    use std::io::{Read as _, Seek as _, SeekFrom};
                    let mut edges = Vec::with_capacity(64);
                    let mut head = [0u8; 32];
                    let n = f.read(&mut head).unwrap_or(0);
                    edges.extend_from_slice(&head[..n]);
                    let len = m.len();
                    if len > 32 {
                        let mut tail = [0u8; 32];
                        let start = len.saturating_sub(32);
                        if f.seek(SeekFrom::Start(start)).is_ok() {
                            let n = f.read(&mut tail).unwrap_or(0);
                            edges.extend_from_slice(&tail[..n]);
                        }
                    }
                    use blake2::Digest as _;
                    let h = blake2::Blake2b512::digest(&edges);
                    u64::from_le_bytes(h[..8].try_into().unwrap())
                })
                .unwrap_or(0);
            (
                m.len(),
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos() as u64),
                edge_mix,
            )
        })
        .unwrap_or((0, 0, 0))
}

/// The WAL signature a `watches_wal` extractor recorded last scan.
fn stored_wal_sig(st: &crate::history::store::FileState) -> (u64, u64, u64) {
    st.aux
        .get("wal")
        .and_then(|v| serde_json::from_value::<(u64, u64, u64)>(v.clone()).ok())
        .unwrap_or((0, 0, 0))
}

/// Matching files under `root`, newest first — so a budgeted pass always
/// covers the files still being written before it reaches cold history.
/// The [`MAX_TRACKED_FILES`] cap applies *after* the sort: cutting the walk
/// early would bound memory but could leave the newest file outside the
/// tracked set entirely.
fn collect(root: &Path, glob: &str) -> Vec<FileSig> {
    let mut files: Vec<FileSig> = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let ft = entry.file_type();
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !crate::plugin::engine_logfile::glob_matches(glob, &name) {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        files.push(FileSig {
            path: entry.path().to_path_buf(),
            size: meta.len(),
            mtime: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64),
        });
    }
    files.sort_by_key(|f| std::cmp::Reverse(f.mtime));
    files.truncate(MAX_TRACKED_FILES);
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::formats::Extraction;
    use crate::history::store::{FileState, HistoryStore};
    use crate::history::UsageRecord;
    use crate::plugin::manifest::PluginManifest;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A SQLite-shaped stub: consumes the file in one pass and watches
    /// the `-wal` sibling for writes the `.db` signature misses.
    struct WalStub {
        calls: AtomicUsize,
    }
    impl HistoryExtractor for WalStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            _byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Extraction {
                cursor: st.size,
                ..Default::default()
            })
        }
        fn watches_wal(&self) -> bool {
            true
        }
    }

    /// A byte-linear JSONL-shaped source that takes exactly two capped
    /// passes. The second slice re-emits the first id to prove the stored
    /// ring still dedups across a reopen.
    struct LinearCapStub;
    impl HistoryExtractor for LinearCapStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            let cursor = st.cursor.saturating_add(byte_cap).min(st.size);
            let record = |key: &str, input: u64| UsageRecord {
                ts: chrono::Utc::now(),
                provider: String::new(),
                project: "p".into(),
                session_id: "s".into(),
                model: "m".into(),
                input,
                output: 0,
                cache_read: 0,
                cache_write: 0,
                thinking: 0,
                dedup_key: key.into(),
            };
            Ok(Extraction {
                records: if st.cursor == 0 {
                    vec![record("first", 10)]
                } else {
                    vec![record("first", 10), record("second", 20)]
                },
                cursor,
                complete: cursor == st.size,
                // `None` is the extractor contract for a byte-linear
                // JSONL range; the scanner derives its range from cursor.
                range: None,
                ..Default::default()
            })
        }
    }

    /// An incomplete byte-linear extraction used to pin the strict cap
    /// boundary independently of whether a real reader observes EOF.
    struct IncompleteLinearStub;
    impl HistoryExtractor for IncompleteLinearStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            Ok(Extraction {
                cursor: st.cursor.saturating_add(byte_cap).min(st.size),
                complete: false,
                ..Default::default()
            })
        }
    }

    /// An extractor whose cursor is not a JSONL byte offset. Its explicit
    /// range is the semantic gate that excludes it from the per-file byte
    /// budget follow-up signal.
    struct NonLinearStub;
    impl HistoryExtractor for NonLinearStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            Ok(Extraction {
                cursor: st.cursor.saturating_add(byte_cap).min(st.size),
                range: Some((0, 1)),
                complete: false,
                ..Default::default()
            })
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tickover-scan-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The enabled-manifest set for a test that only ever scans as one
    /// provider — the common case. A test exercising a live competitor
    /// (two enabled manifests reaching the same path) builds its own set
    /// instead.
    fn only(id: &str) -> std::collections::HashSet<&str> {
        std::iter::once(id).collect()
    }

    #[test]
    fn a_growing_wal_reopens_an_unchanged_db() {
        let root = tmpdir("wal-root");
        let dir = tmpdir("wal-store");
        fs::write(root.join("conv.db"), b"db-bytes").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = WalStub {
            calls: AtomicUsize::new(0),
        };
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        assert_eq!(ex.calls.load(Ordering::SeqCst), 1);
        // Same signatures, no WAL yet: the second pass is a stat-only skip.
        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        assert_eq!(ex.calls.load(Ordering::SeqCst), 1);
        // Writes landing in the WAL alone must still reopen the db.
        fs::write(root.join("conv.db-wal"), b"new rows").unwrap();
        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        assert_eq!(ex.calls.load(Ordering::SeqCst), 2);
        // Checkpointed away: WAL gone — one reopen to record (0,0), then skip.
        fs::remove_file(root.join("conv.db-wal")).unwrap();
        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        assert_eq!(ex.calls.load(Ordering::SeqCst), 3);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_capped_linear_jsonl_pass_requests_a_follow_up_and_dedups_after_reopen() {
        let root = tmpdir("capped-linear-root");
        let dir = tmpdir("capped-linear-store");
        let file = root.join("t.jsonl");
        fs::File::create(&file)
            .unwrap()
            .set_len(PER_FILE_BYTE_CAP + 1)
            .unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let far = Instant::now() + Duration::from_secs(30);

        let first = scan_root(
            &mut store,
            "p",
            &root,
            "*.jsonl",
            &LinearCapStub,
            far,
            &only("p"),
        );
        assert!(first.partial, "a capped byte-linear pass must be resumed");
        assert_eq!(store.file_state(&file).unwrap().cursor, PER_FILE_BYTE_CAP);

        let second = scan_root(
            &mut store,
            "p",
            &root,
            "*.jsonl",
            &LinearCapStub,
            far,
            &only("p"),
        );
        assert!(!second.partial, "the finishing slice reaches EOF");
        store.commit().unwrap();
        let reopened = HistoryStore::open(&dir).unwrap();
        assert_eq!(
            reopened.live_days().map(|d| d.input).sum::<u64>(),
            30,
            "the repeated first id is deduped while the second id remains"
        );
        assert_eq!(reopened.live_days().map(|d| d.messages).sum::<u32>(), 2);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exactly_capped_linear_pass_does_not_request_a_follow_up() {
        let root = tmpdir("exact-cap-root");
        let dir = tmpdir("exact-cap-store");
        let file = root.join("t.jsonl");
        fs::File::create(&file)
            .unwrap()
            .set_len(PER_FILE_BYTE_CAP)
            .unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();

        let outcome = scan_root(
            &mut store,
            "p",
            &root,
            "*.jsonl",
            &IncompleteLinearStub,
            Instant::now() + Duration::from_secs(30),
            &only("p"),
        );
        assert!(
            !outcome.partial,
            "the strict budget test is remaining bytes > cap, not >= cap"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_non_linear_incomplete_extraction_does_not_spend_the_jsonl_budget_signal() {
        let root = tmpdir("nonlinear-root");
        let dir = tmpdir("nonlinear-store");
        fs::File::create(root.join("t.db"))
            .unwrap()
            .set_len(PER_FILE_BYTE_CAP + 1)
            .unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();

        let outcome = scan_root(
            &mut store,
            "p",
            &root,
            "*.db",
            &NonLinearStub,
            Instant::now() + Duration::from_secs(30),
            &only("p"),
        );
        assert!(
            !outcome.partial,
            "an explicit non-byte range is not a JSONL cap follow-up"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A Claude transcript line: `id`, `input`, `output` are the knobs
    /// the delta tests turn.
    fn claude_line(id: &str, input: u64, output: u64) -> String {
        format!(
            r#"{{"type":"assistant","isSidechain":false,"sessionId":"s1","cwd":"/u/proj","timestamp":"2026-09-22T14:30:00.000Z","message":{{"id":"{id}","model":"m","usage":{{"input_tokens":{input},"output_tokens":{output}}}}}}}"#
        )
    }

    #[test]
    fn a_reemitted_id_reports_only_its_growth() {
        // Claude streams a message's usage under one message.id: the
        // persisted ring must emit the *delta* of the later re-emission,
        // not drop it (first-wins) and not re-count it (naive).
        let root = tmpdir("delta-root");
        let dir = tmpdir("delta-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        // The stream continues: same id, output grew 10 -> 25.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("t.jsonl"))
            .unwrap();
        use std::io::Write as _;
        writeln!(f, "{}", claude_line("m1", 100, 25)).unwrap();
        drop(f);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();

        let live: Vec<_> = store.live_days().cloned().collect();
        let total_out: u64 = live.iter().map(|d| d.output).sum();
        let total_in: u64 = live.iter().map(|d| d.input).sum();
        let total_msgs: u32 = live.iter().map(|d| d.messages).sum();
        assert_eq!(total_out, 25, "the final observation wins");
        assert_eq!(total_in, 100, "input did not grow — no delta");
        assert_eq!(total_msgs, 1, "a re-emission is not a second message");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_same_size_wal_rewrite_reopens_the_db() {
        // A checkpoint resets the WAL header salts and later writes can
        // land at the same length inside one mtime tick — stat alone calls
        // that "unchanged"; the header mix must not.
        let root = tmpdir("wal-mix-root");
        let dir = tmpdir("wal-mix-store");
        fs::write(root.join("conv.db"), b"db-bytes").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = WalStub {
            calls: AtomicUsize::new(0),
        };
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        fs::write(
            root.join("conv.db-wal"),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        assert_eq!(ex.calls.load(Ordering::SeqCst), 2);
        // Same length, different bytes — the sig must still move.
        fs::write(
            root.join("conv.db-wal"),
            b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap();
        scan_root(&mut store, "agy", &root, "*.db", &ex, far, &only("agy"));
        assert_eq!(ex.calls.load(Ordering::SeqCst), 3);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_regressed_reemission_does_not_lower_the_baseline() {
        // Claude re-emits usage as it streams; a provider hiccup can send
        // a *smaller* snapshot. If that lowered the baseline, the next
        // partial recovery would emit phantom growth — so the baseline
        // must track the componentwise high-water mark.
        let root = tmpdir("regress-root");
        let dir = tmpdir("regress-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 30) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();

        // The stream regresses to (100,20) then partially recovers to
        // (100,25): both are below the high-water output of 30, so
        // neither may emit.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("t.jsonl"))
            .unwrap();
        use std::io::Write as _;
        writeln!(f, "{}", claude_line("m1", 100, 20)).unwrap();
        writeln!(f, "{}", claude_line("m1", 100, 25)).unwrap();
        drop(f);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let total_out: u64 = store.live_days().map(|d| d.output).sum();
        assert_eq!(total_out, 30, "regressed snapshots emit no growth");

        // Genuine growth past the high-water mark still counts.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("t.jsonl"))
            .unwrap();
        writeln!(f, "{}", claude_line("m1", 100, 40)).unwrap();
        drop(f);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let total_out: u64 = store.live_days().map(|d| d.output).sum();
        assert_eq!(total_out, 40, "growth past the high-water mark counts");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_shared_across_files_counts_once_and_stays_owned() {
        // Grok's unified log and the session file carry the same turn;
        // whichever file emits first owns the key globally. The second
        // file's sightings — including grown ones — are duplicates of the
        // owner's event, not new usage: they must skip outright and never
        // acquire a baseline to delta from.
        let root = tmpdir("xfile-root");
        let dir = tmpdir("xfile-store");
        fs::write(root.join("a.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        fs::write(root.join("b.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            100,
            "one event, one count"
        );

        // The stream keeps updating under the same id in *both* files:
        // only the owner's delta may land.
        for name in ["a.jsonl", "b.jsonl"] {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(root.join(name))
                .unwrap();
            use std::io::Write as _;
            writeln!(f, "{}", claude_line("m1", 100, 40)).unwrap();
        }
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let live: Vec<_> = store.live_days().cloned().collect();
        assert_eq!(
            live.iter().map(|d| d.output).sum::<u64>(),
            40,
            "the growth is counted once, by the owner"
        );
        assert_eq!(live.iter().map(|d| d.messages).sum::<u32>(), 1);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_claimed_by_one_provider_is_refused_to_another() {
        // Two manifests with overlapping roots (no shipped pair does this,
        // but a user's own manifest can) can offer the same path to a
        // second provider's scan. The path's cursor already sits at EOF
        // from the first provider's pass, so the second provider gains
        // nothing by touching it — but the owning stamp must not flip to
        // it either, or the file's already-counted usage reads as the
        // second provider's from here on.
        let root = tmpdir("shared-root");
        let dir = tmpdir("shared-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        // Both manifests are enabled for the whole tick this simulates —
        // it is the overlapping root, not a disabled competitor, that is
        // under test here.
        let both: std::collections::HashSet<&str> = ["claude", "codex"].into_iter().collect();

        scan_root(&mut store, "claude", &root, "*.jsonl", &ex, far, &both);
        store.commit().unwrap();
        assert_eq!(store.live_days().map(|d| d.input).sum::<u64>(), 100);

        // A second, differently-provider'd walk reaches the same file.
        let outcome = scan_root(&mut store, "codex", &root, "*.jsonl", &ex, far, &both);
        store.commit().unwrap();
        assert_eq!(
            outcome.claimed_by_another, 1,
            "a permanent zero must carry a visible cause, not just silence"
        );

        let key = root.join("t.jsonl").to_string_lossy().into_owned();
        let st = store.file_state(Path::new(&key)).unwrap();
        assert_eq!(
            st.provider, "claude",
            "ownership must not flip to whoever scanned it last"
        );
        assert_eq!(
            store.live_days().filter(|d| d.provider == "codex").count(),
            0,
            "the non-owning provider must not claim any of the file's coverage"
        );
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            100,
            "the owner's count is unaffected by the second provider's pass"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_append_retries_the_file_in_full() {
        // If `days.jsonl` can't be written, nothing may move: cursor,
        // dedup rings and the global ring all gate the retry — a mark
        // that survived a failed append would eat the re-emission.
        let root = tmpdir("fail-root");
        let dir = tmpdir("fail-store");
        fs::File::create(root.join("t.jsonl"))
            .unwrap()
            .set_len(PER_FILE_BYTE_CAP + 1)
            .unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = LinearCapStub;
        let far = Instant::now() + Duration::from_secs(30);

        // Poison the sink: a directory where the file must be.
        fs::create_dir(dir.join("days.jsonl")).unwrap();
        let outcome = scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        assert!(
            !outcome.partial,
            "an append failure must not request a follow-up it did not commit"
        );
        let key = root.join("t.jsonl").to_string_lossy().into_owned();
        let st = store.file_state(Path::new(&key)).unwrap();
        assert_eq!(st.cursor, 0, "a failed append must not move the cursor");
        assert!(!st.seen("first"), "the ring must not mark a lost record");

        fs::remove_dir(dir.join("days.jsonl")).unwrap();
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let live: Vec<_> = store.live_days().cloned().collect();
        assert_eq!(live.iter().map(|d| d.input).sum::<u64>(), 10);
        assert_eq!(live.iter().map(|d| d.messages).sum::<u32>(), 1);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A scripted extractor that plays the multi-pass rewrite rescan:
    /// gen 0 emits `shared` and completes; after the rewrite the new
    /// generation's first pass stops mid-file and its finishing pass
    /// re-derives `shared` — a key the *old* generation still owned
    /// globally until `release_owned` ran.
    struct RescanStub {
        calls: AtomicUsize,
    }
    impl HistoryExtractor for RescanStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            _byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let rec = |key: &str, input: u64| UsageRecord {
                ts: chrono::Utc::now(),
                provider: String::new(),
                project: "p".into(),
                session_id: "s".into(),
                model: "m".into(),
                input,
                output: 0,
                cache_read: 0,
                cache_write: 0,
                thinking: 0,
                dedup_key: key.into(),
            };
            let mid = st.size / 2;
            Ok(match n {
                0 => Extraction {
                    records: vec![rec("shared", 10)],
                    cursor: st.size,
                    complete: true,
                    ..Default::default()
                },
                1 => Extraction {
                    records: vec![rec("fresh", 5)],
                    cursor: mid,
                    range: Some((0, mid)),
                    complete: false,
                    ..Default::default()
                },
                _ => Extraction {
                    records: vec![rec("shared", 20)],
                    cursor: st.size,
                    range: Some((mid, st.size)),
                    complete: true,
                    ..Default::default()
                },
            })
        }
    }

    #[test]
    fn a_rewrites_later_passes_are_not_ring_evicted_self() {
        // A rewritten file rescans from origin, but a large rescan spans
        // passes: pass 2+ resumes with `resume_from > 0`, where a key the
        // *old* generation still owned globally would read as a
        // ring-evicted repeat and be eaten. `release_owned` on reset must
        // let the rescan re-own its keys.
        let root = tmpdir("rescan-root");
        let dir = tmpdir("rescan-store");
        fs::write(root.join("t.jsonl"), "first generation bytes").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = RescanStub {
            calls: AtomicUsize::new(0),
        };
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p"));
        store.commit().unwrap();
        assert_eq!(store.live_days().map(|d| d.input).sum::<u64>(), 10);

        // Rewrite: new bytes, new generation.
        fs::write(root.join("t.jsonl"), "second generation bytes, different").unwrap();
        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p")); // truncated pass 1
        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p")); // completing pass 2
        store.commit().unwrap();
        let live: Vec<_> = store.live_days().cloned().collect();
        assert_eq!(
            live.iter().map(|d| d.input).sum::<u64>(),
            25,
            "gen 1 = 5 (fresh) + 20 (re-derived shared); gen 0 filtered"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An extraction that read to EOF but failed every record: the
    /// tombstone must stay gated — it would seal away coverage this
    /// pass could not read.
    struct CorruptStub;
    impl HistoryExtractor for CorruptStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            _byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            Ok(Extraction {
                cursor: st.size,
                complete: true,
                skipped_unparsed: 3,
                ..Default::default()
            })
        }
    }

    #[test]
    fn a_fully_unparseable_pass_emits_no_tombstone() {
        let root = tmpdir("corrupt-root");
        let dir = tmpdir("corrupt-store");
        fs::write(root.join("t.jsonl"), "garbage").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(
            &mut store,
            "p",
            &root,
            "*.jsonl",
            &CorruptStub,
            far,
            &only("p"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().count(),
            0,
            "skipped records are not an empty source — no tombstone line"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A record whose timestamp's year cannot fit `"YYYY-MM-DDTHH"` —
    /// Antigravity's protobuf seconds are the one path that can still
    /// produce this; the JSONL extractors already refuse a timestamp
    /// string RFC 3339 can't parse.
    struct FarFutureStub;
    impl HistoryExtractor for FarFutureStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            _byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            Ok(Extraction {
                records: vec![UsageRecord {
                    ts: chrono::DateTime::from_timestamp(253_402_300_800, 0).unwrap(),
                    provider: String::new(),
                    project: "p".into(),
                    session_id: "s".into(),
                    model: "m".into(),
                    input: 999,
                    output: 0,
                    cache_read: 0,
                    cache_write: 0,
                    thinking: 0,
                    dedup_key: "future".into(),
                }],
                cursor: st.size,
                complete: true,
                ..Default::default()
            })
        }
    }

    #[test]
    fn a_record_with_a_year_past_9999_is_dropped_and_counted_as_drift() {
        let root = tmpdir("future-ts-root");
        let dir = tmpdir("future-ts-store");
        fs::write(root.join("t.jsonl"), "x").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let far = Instant::now() + Duration::from_secs(30);

        let outcome = scan_root(
            &mut store,
            "p",
            &root,
            "*.jsonl",
            &FarFutureStub,
            far,
            &only("p"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().count(),
            0,
            "a bucket key the query layer can never parse back must not be written"
        );
        assert_eq!(
            outcome.skipped_unparsed, 1,
            "the drop must be visible, not silent"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_torn_tail_at_eof_does_not_seal() {
        // A writer mid-line at EOF leaves bytes past the last newline:
        // the pass didn't consume the file's content, so its line must
        // not carry `full` — the seal would kill coverage the pass never
        // produced.
        let root = tmpdir("torn-root");
        let dir = tmpdir("torn-store");
        let first = claude_line("m1", 100, 10);
        let second = claude_line("m2", 200, 20);
        // `second` is deliberately missing its newline — a torn tail.
        fs::write(root.join("t.jsonl"), format!("{first}\n{second}")).unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let live: Vec<_> = store.live_days().cloned().collect();
        assert_eq!(live.iter().map(|d| d.input).sum::<u64>(), 100);
        assert!(
            live.iter().all(|d| !d.full),
            "a torn tail must not seal coverage"
        );

        // Re-reading the still-torn tail makes no cursor progress. It must
        // not request a cap follow-up forever just because the file is open.
        let stalled = scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        assert!(!stalled.partial, "a torn tail is not capped progress");
        assert_eq!(
            store.file_state(&root.join("t.jsonl")).unwrap().cursor,
            first.len() as u64 + 1,
            "the completed first line, including its newline, remains the cursor"
        );

        // The writer finishes the line: the next pass reads it and seals.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("t.jsonl"))
            .unwrap();
        use std::io::Write as _;
        writeln!(f).unwrap();
        drop(f);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let live: Vec<_> = store.live_days().cloned().collect();
        assert_eq!(live.iter().map(|d| d.input).sum::<u64>(), 300);
        assert!(live.iter().any(|d| d.full));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A minimal manifest declaring only what [`crate::history::scan_tick`]
    /// reads: the `[history]` section's format/root/glob. `[[windows]]` and
    /// `[logfile]` are here only because `PluginManifest::from_str` won't
    /// validate without them, not because the scan path touches them.
    fn history_manifest(id: &str, format: &str, root: &Path, glob: &str) -> PluginManifest {
        let text = format!(
            r#"
id         = "{id}"
name       = "Sample"
menu_label = "Sa"
order      = 1
engine     = "log-file"
requires_reader = ["reading-history"]

[[windows]]
label = "5H"
role  = "primary"
[windows.period]
mode    = "assumed"
assumed = 300
[windows.source]
used_percent_path = "used_percent"
resets_at_path    = "resets_at"

[logfile]
root          = "{root_display}"
glob          = "*.jsonl"
container_key = "rate_limits"

[history]
format = "{format}"
root   = "{root_display}"
glob   = "{glob}"
"#,
            root_display = root.display().to_string().replace('\\', "\\\\")
        );
        PluginManifest::from_str(&text).unwrap_or_else(|e| panic!("fixture manifest: {e}"))
    }

    #[test]
    fn a_second_scan_tick_over_an_unchanged_tree_leaves_state_json_untouched() {
        // The store's dirty flag only pays off if the scanner stops
        // reaching for a mutable `FileState` merely to look at one: a tick
        // that changes nothing (every file's signature already matches,
        // `prune_missing_files` confirms nothing gone) must not rewrite
        // `state.json` at all, while a tick that does change a file must.
        let root = tmpdir("ticksave-root");
        let dir = tmpdir("ticksave-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let manifests = vec![history_manifest(
            "claude",
            "claude-transcripts",
            &root,
            "*.jsonl",
        )];
        let mut store = HistoryStore::open(&dir).unwrap();
        let _ = crate::history::scan_tick(&mut store, &manifests, &only("claude"), &|_| {
            BTreeMap::new()
        });
        store.commit().unwrap();

        let path = dir.join("state.json");
        let before_meta = fs::metadata(&path).unwrap();
        let before_bytes = fs::read(&path).unwrap();

        // Nothing on disk changed since the first tick: every signature
        // still matches, and the tracked file still exists, so
        // `prune_missing_files` confirms nothing gone either.
        let scans = crate::history::scan_tick(&mut store, &manifests, &only("claude"), &|_| {
            BTreeMap::new()
        });
        assert_eq!(scans[0].outcome.files_scanned, 0, "nothing needed reading");
        store.commit().unwrap();

        let after_meta = fs::metadata(&path).unwrap();
        let after_bytes = fs::read(&path).unwrap();
        assert_eq!(
            before_bytes, after_bytes,
            "an unchanged tick must not rewrite the bytes"
        );
        assert_eq!(
            before_meta.modified().unwrap(),
            after_meta.modified().unwrap(),
            "an unchanged tick must not touch the file at all, not just leave it byte-identical"
        );
        assert!(
            !dir.join("state-hot.json").exists(),
            "nor write the hot file in its place"
        );

        // A real change must still reach disk on the very next commit.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("t.jsonl"))
            .unwrap();
        use std::io::Write as _;
        writeln!(f, "{}", claude_line("m1", 100, 40)).unwrap();
        drop(f);
        let scans = crate::history::scan_tick(&mut store, &manifests, &only("claude"), &|_| {
            BTreeMap::new()
        });
        assert_eq!(scans[0].outcome.files_scanned, 1);
        store.commit().unwrap();
        // The change goes to the hot file, not the snapshot; what a fresh
        // open reads back is what counts.
        let file = root.join("t.jsonl");
        let reopened = HistoryStore::open(&dir).unwrap();
        assert_eq!(
            reopened.file_state(&file).unwrap().cursor,
            store.file_state(&file).unwrap().cursor,
            "the changed cursor must reach disk"
        );
        assert_eq!(fs::read(&path).unwrap(), before_bytes);
        assert!(
            dir.join("state-hot.json").exists(),
            "by way of the hot file"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_claim_from_a_manifest_no_longer_in_the_registry_is_released() {
        // A manifest id can be renamed or removed outright: either way
        // its old claim on a path is stale, not a live one, and a
        // differently-provider'd walk over the same path may take it
        // over — otherwise nothing ever recovers it, and the file reads
        // as permanently claimed by a provider that no longer exists. A
        // manifest merely *disabled* for one run is a different case
        // entirely — see
        // `a_merely_disabled_providers_claim_is_not_taken_over` — because
        // it still answers to `known`, built from the whole registry, not
        // from what is enabled this tick.
        let root = tmpdir("stale-claim-root");
        let dir = tmpdir("stale-claim-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(
            &mut store,
            "codex-old",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("codex-old"),
        );
        store.commit().unwrap();
        let key = root.join("t.jsonl").to_string_lossy().into_owned();
        assert_eq!(
            store.file_state(Path::new(&key)).unwrap().provider,
            "codex-old"
        );

        // "codex-old" is gone from the registry entirely — renamed to
        // "codex-new", or removed outright.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("t.jsonl"))
            .unwrap();
        use std::io::Write as _;
        writeln!(f, "{}", claude_line("m2", 50, 5)).unwrap();
        drop(f);
        scan_root(
            &mut store,
            "codex-new",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("codex-new"),
        );
        store.commit().unwrap();

        assert_eq!(
            store.file_state(Path::new(&key)).unwrap().provider,
            "codex-new",
            "a stale owner's claim must be released to a live provider"
        );
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            150,
            "the new owner must actually read the file, not skip it as still claimed"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_merely_disabled_providers_claim_is_not_taken_over() {
        // A provider toggled off for one run is not gone from the
        // registry — `known` still names it, because it is built from
        // every manifest the registry has, not from what is enabled this
        // tick. An overlapping root's differently-provider'd walk must
        // still be refused, or re-enabling the true owner later would
        // find its file quietly reassigned to whichever provider
        // happened to scan it while it was off.
        let root = tmpdir("disabled-claim-root");
        let dir = tmpdir("disabled-claim-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        // The registry still knows both ids even though only "grok" is
        // enabled this tick — "claude" is merely toggled off, not gone.
        let known = only("claude")
            .into_iter()
            .chain(only("grok"))
            .collect::<std::collections::HashSet<&str>>();

        scan_root(&mut store, "claude", &root, "*.jsonl", &ex, far, &known);
        store.commit().unwrap();
        let key = root.join("t.jsonl").to_string_lossy().into_owned();
        assert_eq!(
            store.file_state(Path::new(&key)).unwrap().provider,
            "claude"
        );

        // "claude" is disabled this tick; only "grok" runs, and its root
        // happens to overlap.
        let outcome = scan_root(&mut store, "grok", &root, "*.jsonl", &ex, far, &known);
        store.commit().unwrap();

        assert_eq!(
            store.file_state(Path::new(&key)).unwrap().provider,
            "claude",
            "a disabled provider's claim must survive a run it does not take part in"
        );
        assert_eq!(
            outcome.claimed_by_another, 1,
            "grok's skip must be visible, not silent"
        );
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            100,
            "the disabled owner's figure is unaffected by the other provider's pass"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_tick_must_be_given_the_registrys_known_ids_not_just_the_enabled_ones() {
        // The bug this pins lives one level up from `scan_root`'s own
        // ownership check: `scan_tick` must be handed `known` built from
        // *every* manifest the registry has, never derived from its own
        // `manifests` parameter — that parameter is already filtered to
        // enabled manifests by both real callers, so building `known` from
        // it would make a merely-disabled provider indistinguishable from
        // a removed one and hand its claim away for the one tick it is
        // off.
        let root = tmpdir("registry-known-root");
        let dir = tmpdir("registry-known-store");
        fs::write(root.join("t.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        let claude = history_manifest("claude", "claude-transcripts", &root, "*.jsonl");
        let grok = history_manifest("grok", "claude-transcripts", &root, "*.jsonl");
        let registry: std::collections::HashSet<&str> = ["claude", "grok"].into_iter().collect();

        let mut store = HistoryStore::open(&dir).unwrap();
        // Tick 1: both enabled — "claude" reaches the file first.
        crate::history::scan_tick(
            &mut store,
            &[claude.clone(), grok.clone()],
            &registry,
            &|_| BTreeMap::new(),
        );
        store.commit().unwrap();
        let key = root.join("t.jsonl").to_string_lossy().into_owned();
        assert_eq!(
            store.file_state(Path::new(&key)).unwrap().provider,
            "claude"
        );

        // Tick 2: "claude" is disabled for this run alone — only "grok" is
        // in the manifests this tick scans — but the registry (and so
        // `known`) still names both.
        crate::history::scan_tick(&mut store, &[grok], &registry, &|_| BTreeMap::new());
        store.commit().unwrap();

        assert_eq!(
            store.file_state(Path::new(&key)).unwrap().provider,
            "claude",
            "a provider disabled for one tick must not lose its claim"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_differently_resolved_root_between_ticks_does_not_prune_a_files_state() {
        // The panel and `tickover stats` can resolve the same provider's
        // root differently across processes (a different `CODEX_HOME` or
        // `CLAUDE_CONFIG_DIR` in one of the two environments) while
        // sharing one store. A tick that happens to resolve a different
        // root must not read the other resolution's still-existing file
        // as gone.
        let root_a = tmpdir("resolve-a-root");
        let root_b = tmpdir("resolve-b-root");
        let dir = tmpdir("resolve-store");
        fs::write(root_a.join("a.jsonl"), claude_line("m1", 100, 10) + "\n").unwrap();
        fs::write(root_b.join("b.jsonl"), claude_line("m2", 50, 5) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();

        let manifest_a = history_manifest("claude", "claude-transcripts", &root_a, "*.jsonl");
        let _ = crate::history::scan_tick(&mut store, &[manifest_a], &only("claude"), &|_| {
            BTreeMap::new()
        });
        store.commit().unwrap();
        let a_key = root_a.join("a.jsonl").to_string_lossy().into_owned();
        assert!(store.file_state(Path::new(&a_key)).is_some());

        // A later tick resolves the same provider id to a *different*
        // root — a different environment, not a manifest edit — and
        // scans that instead.
        let manifest_b = history_manifest("claude", "claude-transcripts", &root_b, "*.jsonl");
        let _ = crate::history::scan_tick(&mut store, &[manifest_b], &only("claude"), &|_| {
            BTreeMap::new()
        });
        store.commit().unwrap();

        assert!(
            store.file_state(Path::new(&a_key)).is_some(),
            "a.jsonl still exists on disk — a different root resolution must not prune it"
        );
        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A scripted two-slice extractor: call 0/2 emit the file's first half
    /// (stopping mid-file, `complete: false`), call 1/3 emit the second
    /// half (`complete: true`). Ingest and a later from-scratch rescan
    /// both take this shape, so the same stub drives both — the rescan's
    /// second slice adds `"third"`, a key never seen before, so a pass
    /// that wrongly drops `"second"` still has something of its own to
    /// seal with.
    struct PruneRescanStub {
        calls: AtomicUsize,
    }
    impl HistoryExtractor for PruneRescanStub {
        fn extract(
            &self,
            _path: &Path,
            _root: &Path,
            st: &mut FileState,
            _byte_cap: u64,
            _deadline: Instant,
        ) -> io::Result<Extraction> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let mid = st.size / 2;
            let rec = |key: &str, input: u64| UsageRecord {
                ts: chrono::Utc::now(),
                provider: String::new(),
                project: "p".into(),
                session_id: "s".into(),
                model: "m".into(),
                input,
                output: 0,
                cache_read: 0,
                cache_write: 0,
                thinking: 0,
                dedup_key: key.into(),
            };
            Ok(match n {
                0 => Extraction {
                    records: vec![rec("first", 10)],
                    cursor: mid,
                    range: Some((0, mid)),
                    complete: false,
                    ..Default::default()
                },
                1 => Extraction {
                    records: vec![rec("second", 20)],
                    cursor: st.size,
                    range: Some((mid, st.size)),
                    complete: true,
                    ..Default::default()
                },
                2 => Extraction {
                    records: vec![rec("first", 10)],
                    cursor: mid,
                    range: Some((0, mid)),
                    complete: false,
                    ..Default::default()
                },
                _ => Extraction {
                    records: vec![rec("second", 20), rec("third", 5)],
                    cursor: st.size,
                    range: Some((mid, st.size)),
                    complete: true,
                    ..Default::default()
                },
            })
        }
    }

    #[test]
    fn a_pruned_files_from_scratch_rescan_recovers_its_own_ids() {
        // Ingest a file across two passes, then drop its state the way a
        // manifest edit that narrows a provider's root can leave it —
        // unreachable by that provider's own walk, but the file itself
        // untouched (`prune_missing_files` no longer drops this case; the
        // state is removed here directly to reach the same starting
        // point). A rescan starts the file over from byte zero, but its
        // *second* pass still resumes mid-file (`resume_from > 0`) —
        // exactly the shape the ordinary rewrite path's
        // `ring_evicted_self` exception was built for, so unless the
        // file's stale ownership is released the moment `begin_file`
        // gives it a fresh life, that pass reads its own already-owned
        // ids as duplicates, seals over the line that held them, and the
        // tokens vanish for good.
        let root = tmpdir("prune-rescan-root");
        let dir = tmpdir("prune-rescan-store");
        fs::write(root.join("t.jsonl"), "0123456789abcdef").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = PruneRescanStub {
            calls: AtomicUsize::new(0),
        };
        let far = Instant::now() + Duration::from_secs(30);

        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p"));
        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p"));
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            30,
            "first(10) + second(20)"
        );

        let key = root.join("t.jsonl").to_string_lossy().into_owned();
        store.state_mut().files.remove(&key);
        store.commit().unwrap();

        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p"));
        scan_root(&mut store, "p", &root, "*.jsonl", &ex, far, &only("p"));
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            35,
            "first(10) + second(20) + third(5) — none of the rescan's own ids are lost"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_one_file_leaves_another_files_ownership_alone() {
        // Dropping a file's state touches no ring entry at all — a and b's
        // ownership of an unrelated id must survive dropping c's state
        // exactly as if c had never existed for the ring's purposes.
        let root = tmpdir("prune-xfile-root");
        let dir = tmpdir("prune-xfile-store");
        fs::write(root.join("a.jsonl"), claude_line("shared", 100, 10) + "\n").unwrap();
        fs::write(root.join("b.jsonl"), claude_line("shared", 100, 10) + "\n").unwrap();
        fs::write(root.join("c.jsonl"), claude_line("solo", 7, 1) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            107,
            "whichever of a/b scanned first (100) + c.jsonl's 7; the other's 100 is the duplicate"
        );

        // Drop only c.jsonl's state — a and b are untouched.
        let c_key = root.join("c.jsonl").to_string_lossy().into_owned();
        store.state_mut().files.remove(&c_key);
        store.commit().unwrap();
        assert!(store.file_state(Path::new(&c_key)).is_none());

        // Whichever of a/b scanned first owns "shared"; the other must
        // still read as its duplicate, not as newly unowned.
        let a_key = root.join("a.jsonl").to_string_lossy().into_owned();
        let b_key = root.join("b.jsonl").to_string_lossy().into_owned();
        let (owner, dup) = if store.owns_globally(&a_key, "shared") {
            (&a_key, &b_key)
        } else {
            (&b_key, &a_key)
        };
        assert!(store.owns_globally(owner, "shared"));
        assert!(store.seen_globally(dup, "shared"));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pruned_owners_id_still_suppresses_a_kept_second_file() {
        // The owner's day lines survive its prune (only its *state* was
        // dropped), so "shared"'s tokens are still live under them. A
        // second, still-tracked file re-emitting the same id later — a
        // genuine mid-stream growth it had never seen before — must keep
        // reading it as somebody else's, or the same usage counts twice.
        let owner_root = tmpdir("pruned-owner-root");
        let kept_root = tmpdir("pruned-kept-root");
        let dir = tmpdir("pruned-owner-store");
        fs::write(
            owner_root.join("owner.jsonl"),
            claude_line("shared", 100, 10) + "\n",
        )
        .unwrap();
        fs::write(
            kept_root.join("kept.jsonl"),
            claude_line("shared", 100, 10) + "\n",
        )
        .unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        scan_root(
            &mut store,
            "claude",
            &owner_root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        scan_root(
            &mut store,
            "claude",
            &kept_root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            100,
            "one event, one count"
        );

        // Whichever of the two files scanned first owns "shared"; prune it
        // and keep the other by name.
        let owner_key = owner_root
            .join("owner.jsonl")
            .to_string_lossy()
            .into_owned();
        let kept_key = kept_root.join("kept.jsonl").to_string_lossy().into_owned();
        let (owner_key, kept_key) = if store.owns_globally(&owner_key, "shared") {
            (owner_key, kept_key)
        } else {
            (kept_key, owner_key)
        };
        let kept_dir = Path::new(&kept_key).parent().unwrap().to_path_buf();
        store.state_mut().files.remove(&owner_key);
        store.commit().unwrap();
        assert!(store.file_state(Path::new(&owner_key)).is_none());
        assert!(store.file_state(Path::new(&kept_key)).is_some());

        // The kept file grows, re-emitting "shared" at a new byte range it
        // had never read before.
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new().append(true).open(&kept_key).unwrap();
        writeln!(f, "{}", claude_line("shared", 100, 40)).unwrap();
        drop(f);
        scan_root(
            &mut store,
            "claude",
            &kept_dir,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            100,
            "the pruned owner's line still holds the only count; the \
             kept file's late re-emission of the same id must not add \
             a second"
        );
        let _ = fs::remove_dir_all(&owner_root);
        let _ = fs::remove_dir_all(&kept_root);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rewrite_still_releases_so_a_different_file_can_claim_the_id() {
        // Contrast with the prune case above: a rewrite's old generation
        // really does die (its lines are superseded, not merely
        // orphaned), so the ids it owned must go back to the pool
        // outright — a second file carrying the same id afterwards is not
        // a duplicate of anything still live and may count.
        let root = tmpdir("rewrite-release-root");
        let dir = tmpdir("rewrite-release-store");
        fs::write(root.join("a.jsonl"), claude_line("shared", 100, 10) + "\n").unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(store.live_days().map(|d| d.input).sum::<u64>(), 100);

        // Rewrite: different bytes, no more "shared" in this file at all.
        fs::write(root.join("a.jsonl"), claude_line("solo", 1, 1) + "\n").unwrap();
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            1,
            "the old shared(100) is superseded by the rewrite; solo(1) is the new content"
        );

        // A second, unrelated file reuses the same id afterwards.
        fs::write(root.join("b.jsonl"), claude_line("shared", 100, 10) + "\n").unwrap();
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        assert_eq!(
            store.live_days().map(|d| d.input).sum::<u64>(),
            101,
            "b's shared must count now that the rewrite released it"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A Claude transcript line flagged as a sub-agent turn — used both for
    /// a `subagents/` file's own lines and for a parent transcript's echo
    /// of the same event.
    fn claude_sidechain_line(id: &str, input: u64, output: u64) -> String {
        format!(
            r#"{{"type":"assistant","isSidechain":true,"sessionId":"s1","cwd":"/u/proj","timestamp":"2026-09-22T14:30:00.000Z","message":{{"id":"{id}","model":"m","usage":{{"input_tokens":{input},"output_tokens":{output}}}}}}}"#
        )
    }

    #[test]
    fn a_subagent_file_and_its_parents_echo_count_the_turn_once() {
        // The parent transcript carries its own ordinary turn plus an
        // `isSidechain` echo of a turn the sub-agent's own file also
        // holds under the same message id. The echo must not count (it
        // is the duplicate the parent-file skip exists for) and the
        // sub-agent's file must not be dropped either — the turn counts
        // exactly once, from the file that is its only real record.
        let root = tmpdir("subagent-root");
        let dir = tmpdir("subagent-store");
        fs::write(
            root.join("session.jsonl"),
            claude_line("parent-turn", 100, 10) + "\n" + &claude_sidechain_line("shared", 40, 20),
        )
        .unwrap();
        fs::create_dir_all(root.join("subagents")).unwrap();
        fs::write(
            root.join("subagents").join("agent-x.jsonl"),
            claude_sidechain_line("shared", 40, 20) + "\n",
        )
        .unwrap();
        let mut store = HistoryStore::open(&dir).unwrap();
        let ex = crate::history::formats::claude::ClaudeExtractor;
        let far = Instant::now() + Duration::from_secs(30);
        scan_root(
            &mut store,
            "claude",
            &root,
            "*.jsonl",
            &ex,
            far,
            &only("claude"),
        );
        store.commit().unwrap();
        let live: Vec<_> = store.live_days().cloned().collect();
        assert_eq!(
            live.iter().map(|d| d.input).sum::<u64>(),
            140,
            "parent-turn(100) + the sub-agent's own turn(40), once"
        );
        assert_eq!(live.iter().map(|d| d.messages).sum::<u32>(), 2);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dir);
    }
}
