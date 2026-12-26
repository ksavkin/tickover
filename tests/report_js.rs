//! `report.js` adds up in the browser what `query::compute` adds up here. The
//! two cannot share code, so this runs the shipped script under `node` and
//! holds its answer against `compute`'s: over all of history, and over a
//! period, where the reference is `compute` on a store holding only that
//! period's lines. No period filter exists in Rust for the two to share a bug
//! with.
#![cfg(feature = "history")]

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Local, NaiveDate, Utc};
use serde_json::{json, Value};
use tickover::history::pricing;
use tickover::history::query::{self, Stats, Totals};
use tickover::history::report::{self, REPORT_JS};
use tickover::history::report_data::{self, ReportData};
use tickover::history::store::{DayLine, HistoryStore, SCHEMA_VERSION};

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tickover-report-js-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `node`, or a skip message. Skipping is for a machine without it: on CI a
/// missing `node` would silently retire the only check on this arithmetic.
fn node_or_skip() -> bool {
    let found = Command::new("node").arg("--version").output().is_ok();
    assert!(
        found || std::env::var_os("CI").is_none(),
        "CI must have node: tests/report_js.rs is the parity check"
    );
    if !found {
        eprintln!("skipping: no node on PATH");
    }
    found
}

fn run_node(dir: &Path, data: &ReportData, program: &str) -> Value {
    let script = dir.join("report.js");
    std::fs::write(&script, REPORT_JS).unwrap();
    let payload = dir.join("data.json");
    std::fs::write(&payload, report_data::embed_json(data).unwrap()).unwrap();
    let wrapper = format!(
        "const r = require({script:?}); const data = JSON.parse(require('fs').readFileSync({payload:?}, 'utf8')); console.log(JSON.stringify({program}));",
        script = script.display().to_string(),
        payload = payload.display().to_string(),
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(wrapper)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn line(hour: &str, provider: &str, project: &str, model: &str, session: &str, n: u64) -> DayLine {
    DayLine {
        v: SCHEMA_VERSION,
        hour: hour.into(),
        provider: provider.into(),
        project: project.into(),
        model: model.into(),
        session: session.into(),
        file: format!("/{provider}/{session}/{hour}/{model}/{project}"),
        gen: 0,
        lo: 0,
        hi: 0,
        full: false,
        b: 0,
        input: n * 1000,
        output: n * 300,
        cache_read: n * 7000,
        cache_write: n * 11,
        thinking: n * 5,
        messages: n as u32,
    }
}

fn store_of(dir: &Path, lines: &[DayLine]) -> HistoryStore {
    let mut store = HistoryStore::open(dir).unwrap();
    store.append_days(lines).unwrap();
    store.commit().unwrap();
    HistoryStore::open(dir).unwrap()
}

fn enabled() -> HashSet<String> {
    ["claude", "codex"].iter().map(|s| s.to_string()).collect()
}

fn local_date(hour: &str) -> NaiveDate {
    let at = format!("{hour}:00:00Z").parse::<DateTime<Utc>>().unwrap();
    at.with_timezone(&Local).date_naive()
}

fn utc_hour(hour: &str) -> i64 {
    query::parse_bucket_hour(hour).unwrap().timestamp() / 3600
}

fn totals(t: &Totals) -> Value {
    json!({
        "input": t.input, "output": t.output, "cache_read": t.cache_read,
        "cache_write": t.cache_write, "thinking": t.thinking, "messages": t.messages,
    })
}

/// A cost pair as `report.js` states it. Rows round to 1e-7 of a dollar, so
/// the figures compare at a tenth of a cent, past anything the page prints.
fn cost(models: &[(String, Totals)]) -> Value {
    let (v, partial) = pricing::cost_summary(models);
    json!({ "cost": v.map(|c| (c * 1000.0).round() / 1000.0), "partial": partial })
}

fn rounded(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn round_cost(v: &Value) -> Value {
    let c = v["cost"].as_f64().map(rounded);
    json!({ "cost": c, "partial": v["partial"] })
}

fn round_cr_cost(v: &Value) -> Value {
    let c = v["cr_cost"].as_f64().map(rounded);
    json!({ "cost": c, "partial": v["cr_partial"] })
}

/// The reference figures, in the shape `aggregate` answers in, with the
/// orderings that are incidental (session ties) taken out on both sides.
fn expected(st: &Stats) -> Value {
    let ranked = |list: &[(String, Totals)]| -> Value {
        list.iter()
            .map(|(n, t)| json!([n, totals(t)]))
            .collect::<Vec<_>>()
            .into()
    };
    let mut sessions: Vec<Value> = st
        .sessions
        .iter()
        .map(|s| {
            let models: Vec<(String, Totals)> =
                s.models.iter().map(|(m, t)| (m.clone(), *t)).collect();
            json!({
                "provider": s.provider, "project": s.project, "top_model": s.top_model(),
                "totals": totals(&s.totals),
                "cost": cost(&models),
                "first": utc_hour(&s.first_hour), "last": utc_hour(&s.last_hour),
                "first_day": local_date(&s.first_hour).to_string(),
            })
        })
        .collect();
    sessions.sort_by_key(Value::to_string);
    let by_provider: BTreeMap<&String, Value> =
        st.by_provider.iter().map(|(p, t)| (p, totals(t))).collect();
    let provider_costs: BTreeMap<&String, Value> = st
        .by_provider
        .keys()
        .map(|p| (p, cost(&st.provider_models(p))))
        .collect();
    let provider_models: BTreeMap<&String, Value> = st
        .by_provider
        .keys()
        .map(|p| {
            let entries: Vec<Value> = st
                .provider_models(p)
                .into_iter()
                .map(|(m, t)| {
                    let c = cost(&[(m.clone(), t)]);
                    json!([m, totals(&t), c])
                })
                .collect();
            (p, Value::Array(entries))
        })
        .collect();
    let project_costs: BTreeMap<&String, Value> = st
        .projects
        .iter()
        .map(|(p, _)| (p, cost(&st.project_models(p))))
        .collect();
    let daily: BTreeMap<String, Value> = st
        .daily
        .iter()
        .map(|(d, t)| (d.to_string(), totals(t)))
        .collect();
    let weekday_hours: Vec<Vec<u64>> = st.weekday_hours.iter().map(|r| r.to_vec()).collect();
    let (cr_v, cr_p) = report::cache_read_cost(&st.models);
    let cr_cost = json!({ "cost": cr_v.map(rounded), "partial": cr_p });
    let (saved, saved_partial) = report::cache_saved(&st.models);
    json!({
        "total": totals(&st.total),
        "by_provider": by_provider,
        "provider_costs": provider_costs,
        "provider_models": provider_models,
        "models": ranked(&st.models),
        "projects": ranked(&st.projects),
        "project_costs": project_costs,
        "sessions": sessions,
        "weekday_hours": weekday_hours,
        "daily": daily,
        "active_days": st.active_days,
        "cost": cost(&st.models),
        "cr_cost": cr_cost,
        "saved": rounded(saved),
        "saved_partial": saved_partial,
        "hit": st.total.cache_hit_pct().map(rounded),
    })
}

/// `aggregate`'s answer, reduced to what [`expected`] states.
fn normalized(a: &Value) -> Value {
    let mut sessions: Vec<Value> = a["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            json!({
                "provider": s["provider"], "project": s["project"], "top_model": s["top_model"],
                "totals": s["totals"],
                "cost": round_cost(s),
                "first": s["first"], "last": s["last"], "first_day": s["first_day"],
            })
        })
        .collect();
    sessions.sort_by_key(Value::to_string);
    let round_cost_map = |field: &str| -> BTreeMap<String, Value> {
        a[field]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, c)| (k.clone(), round_cost(c)))
            .collect()
    };
    let provider_models: BTreeMap<String, Value> = a["provider_models"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(p, list)| {
            let entries: Vec<Value> = list
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| json!([entry[0], entry[1], round_cost(&entry[2])]))
                .collect();
            (p.clone(), Value::Array(entries))
        })
        .collect();
    json!({
        "total": a["total"],
        "by_provider": a["by_provider"],
        "provider_costs": round_cost_map("provider_costs"),
        "provider_models": provider_models,
        "models": a["models"],
        "projects": a["projects"],
        "project_costs": round_cost_map("project_costs"),
        "sessions": sessions,
        "weekday_hours": a["weekday_hours"],
        "daily": a["daily"],
        "active_days": a["active_days"],
        "cost": round_cost(a),
        "cr_cost": round_cr_cost(a),
        "saved": rounded(a["saved"].as_f64().unwrap()),
        "hit": a["hit"].as_f64().map(rounded),
        "saved_partial": a["saved_partial"],
    })
}

fn stats(store: &HistoryStore) -> Stats {
    query::compute(store, query::ALL_DAYS, &enabled())
}

fn payload(store: &HistoryStore, st: &Stats, cost_on: bool) -> ReportData {
    report_data::build(store, st, &enabled(), cost_on)
}

/// The check itself: `aggregate` over `from..=to` of everything against
/// `compute` over only the lines of `from..=to`.
fn assert_period(lines: &[DayLine], from: Option<NaiveDate>, to: Option<NaiveDate>, tag: &str) {
    let whole_dir = tmpdir(&format!("{tag}-whole"));
    let part_dir = tmpdir(&format!("{tag}-part"));
    let whole = store_of(&whole_dir, lines);
    let inside: Vec<DayLine> = lines
        .iter()
        .filter(|d| {
            let day = local_date(&d.hour);
            from.is_none_or(|f| day >= f) && to.is_none_or(|t| day <= t)
        })
        .cloned()
        .collect();
    let part = store_of(&part_dir, &inside);
    let data = payload(&whole, &stats(&whole), true);
    let quote =
        |d: Option<NaiveDate>| d.map_or("null".to_string(), |d| format!("{:?}", d.to_string()));
    let answer = run_node(
        &whole_dir,
        &data,
        &format!(
            "(a => Object.assign(a, {{hit: r.cacheHit(a.total)}}))(r.aggregate(data, {}, {}))",
            quote(from),
            quote(to)
        ),
    );
    assert_eq!(normalized(&answer), expected(&stats(&part)), "{tag}");
    let _ = std::fs::remove_dir_all(&whole_dir);
    let _ = std::fs::remove_dir_all(&part_dir);
}

/// Three days around local midnights, a session crossing the middle boundary,
/// one provider it shares a project with, a model with no price, and a line
/// recording nothing.
fn history() -> Vec<DayLine> {
    let mut lines = vec![
        line(
            "2026-09-20T10",
            "claude",
            "alpha",
            "claude-sonnet-4",
            "s1",
            3,
        ),
        line(
            "2026-09-20T23",
            "claude",
            "alpha",
            "claude-sonnet-4",
            "s1",
            5,
        ),
        line(
            "2026-09-21T00",
            "claude",
            "alpha",
            "mystery-model-x",
            "s1",
            7,
        ),
        line("2026-09-21T01", "codex", "alpha", "gpt-5", "s2", 2),
        line("2026-09-21T12", "codex", "beta", "gpt-5", "s2", 9),
        line(
            "2026-09-22T12",
            "claude",
            "beta",
            "mystery-model-x",
            "s3",
            4,
        ),
        line(
            "2026-09-22T13",
            "claude",
            "gamma",
            "claude-sonnet-4",
            "s4",
            1,
        ),
    ];
    // Weeks of nothing before the fixture's busy days: the trail must show
    // them flat, not close them up.
    lines.push(line("2026-08-20T10", "codex", "alpha", "gpt-5", "s0", 1));
    let mut nothing = line("2026-09-22T14", "claude", "", "", "", 0);
    nothing.file = "/tombstone".into();
    lines.push(nothing);
    lines
}

#[test]
fn all_of_history_adds_up_the_same() {
    if node_or_skip() {
        assert_period(&history(), None, None, "all");
    }
}

#[test]
fn every_period_of_the_fixture_adds_up_the_same() {
    if !node_or_skip() {
        return;
    }
    let days: Vec<NaiveDate> = (19..=23)
        .map(|d| NaiveDate::from_ymd_opt(2026, 9, d).unwrap())
        .collect();
    for (i, from) in days.iter().enumerate() {
        for to in &days[i..] {
            assert_period(&history(), Some(*from), Some(*to), &format!("{from}-{to}"));
        }
    }
}

#[test]
fn an_open_ended_period_and_an_empty_one_add_up_the_same() {
    if !node_or_skip() {
        return;
    }
    let day = |d| NaiveDate::from_ymd_opt(2026, 9, d);
    assert_period(&history(), day(21), None, "open-end");
    assert_period(&history(), None, day(21), "open-start");
    assert_period(&history(), day(1), day(2), "empty");
}

/// Two clock changes, each with a bucket on the far side, on either side of a
/// local midnight. The child inherits this test with `TZ` set before anything
/// reads it, so `Local` here and in the payload both see that zone.
#[cfg(unix)]
#[test]
fn a_clock_change_adds_up_the_same() {
    const CHILD: &str = "TICKOVER_REPORT_JS_DST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for tz in ["America/New_York", "Australia/Lord_Howe", "Asia/Kolkata"] {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "a_clock_change_adds_up_the_same"])
                .env(CHILD, "1")
                .env("TZ", tz)
                .status()
                .unwrap();
            assert!(status.success(), "{tz}");
        }
        return;
    }
    if !node_or_skip() {
        return;
    }
    let lines: Vec<DayLine> = [
        "2026-03-08T04",
        "2026-03-08T05",
        "2026-03-08T06",
        "2026-03-08T07",
        "2026-11-01T03",
        "2026-11-01T04",
        "2026-11-01T05",
        "2026-11-01T06",
        "2026-11-02T04",
        "2026-11-02T05",
    ]
    .iter()
    .enumerate()
    .map(|(i, h)| line(h, "claude", "alpha", "claude-sonnet-4", "s1", i as u64 + 1))
    .collect();
    let mut days: Vec<NaiveDate> = lines.iter().map(|d| local_date(&d.hour)).collect();
    days.dedup();
    assert_period(&lines, None, None, "dst-all");
    for day in days {
        assert_period(&lines, Some(day), Some(day), &format!("dst-{day}"));
    }
}

#[test]
fn the_script_prints_numbers_the_way_the_page_does() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("formats");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let tokens = [
        1250u64,
        1350,
        2500,
        0,
        7,
        999,
        1000,
        1049,
        1050,
        999_949,
        999_950,
        1_000_000,
        2_500_000_000,
    ];
    let usd = [
        0.125, 0.375, 2.125, 2.135, 2.5, 3.5, 0.0, 0.0005, 0.25, 0.9995, 1.0, 99.994, 99.995,
        100.0, 1234.5,
    ];
    let spans = [(0, 0), (5, 3), (0, 1), (0, 22), (0, 23), (0, 24), (0, 50)];
    let list = |v: Vec<String>| format!("[{}]", v.join(","));
    let answer = run_node(
        &dir,
        &data,
        &format!(
            "{{tokens: {t}.map(r.fmtTokens), ints: {t}.map(r.fmtInt), usd: {u}.map(r.fmtUsd), headline: {u}.map(r.fmtHeadlineUsd), none: r.fmtUsd(null), spans: {s}.map(p => r.fmtSpan(p[0], p[1])), day: r.fmtDay('2026-03-08'), active: [0, 1, 2].map(r.fmtActiveDays)}}",
            t = list(tokens.iter().map(u64::to_string).collect()),
            u = list(usd.iter().map(f64::to_string).collect()),
            s = list(spans.iter().map(|(a, b)| format!("[{a},{b}]")).collect()),
        ),
    );
    let hour = |h: i64| {
        (DateTime::UNIX_EPOCH + chrono::Duration::hours(h))
            .format("%Y-%m-%dT%H")
            .to_string()
    };
    let want = json!({
        "tokens": tokens.iter().map(|n| report::fmt_tokens(*n)).collect::<Vec<_>>(),
        "ints": tokens.iter().map(|n| report::fmt_int(*n)).collect::<Vec<_>>(),
        "usd": usd.iter().map(|v| report::fmt_usd(Some(*v))).collect::<Vec<_>>(),
        "headline": usd.iter().map(|v| report::fmt_headline_usd(*v)).collect::<Vec<_>>(),
        "none": report::fmt_usd(None),
        "spans": spans.iter().map(|(a, b)| report::session_span(&hour(*a), &hour(*b))).collect::<Vec<_>>(),
        "day": NaiveDate::from_ymd_opt(2026, 3, 8).unwrap().format("%d %b %Y").to_string(),
        "active": (0u64..3).map(report::active_days_label).collect::<Vec<_>>(),
    });
    assert_eq!(answer, want);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grouped_projects_add_up_the_same() {
    if !node_or_skip() {
        return;
    }
    let mut wt = line(
        "2026-09-21T10",
        "claude",
        "agent-deadbeef",
        "claude-sonnet-4",
        "s-wt",
        4,
    );
    wt.file =
        "/Users/u/.claude/projects/-Users-u-work-alpha--claude-worktrees-agent-deadbeef/s.jsonl"
            .into();
    let mut main_alpha = line(
        "2026-09-20T10",
        "claude",
        "alpha",
        "claude-sonnet-4",
        "s-main",
        3,
    );
    main_alpha.file = "/Users/u/.claude/projects/-Users-u-work-alpha/s.jsonl".into();
    let ping = line(
        "2026-09-22T12",
        "claude",
        "tickover-ping-123",
        "claude-sonnet-4",
        "s-ping",
        2,
    );
    let unmapped = line("2026-09-22T14", "codex", "w1-fix", "gpt-5", "s-unmapped", 5);
    let lines = vec![main_alpha, wt, ping, unmapped];
    assert_period(&lines, None, None, "grouped-all");
    let day = |d| NaiveDate::from_ymd_opt(2026, 9, d);
    assert_period(&lines, day(21), day(22), "grouped-slice");
}

#[test]
fn prev_period_computes_preceding_spans() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("prev-period");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        "{ all: r.prevPeriod(null, null, '2026-08-20', '2026-09-22'), w7: r.prevPeriod('2026-09-16', '2026-09-22', '2026-08-20', '2026-09-22'), openStart: r.prevPeriod(null, '2026-08-22', '2026-08-20', '2026-09-22') }",
    );
    assert_eq!(out["all"], Value::Null);
    assert_eq!(out["w7"], json!(["2026-09-09", "2026-09-15"]));
    assert_eq!(out["openStart"], json!(["2026-08-17", "2026-08-19"]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plan_ratio_handles_configured_partial_and_empty_plans() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("plan-ratio");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        "{ empty: r.planRatio(400, false, {}, ['claude'], 30), ok: r.planRatio(400, true, {claude: 200, grok: 50}, ['claude', 'codex'], 15), none: r.planRatio(null, false, {claude: 200}, ['claude'], 30) }",
    );
    assert!(out["empty"]["ratio"].is_null());
    assert!(out["none"]["ratio"].is_null());
    assert_eq!(out["ok"]["monthlySum"], json!(200));
    assert_eq!(out["ok"]["partial"], json!(true));
    assert!((out["ok"]["ratio"].as_f64().unwrap() - 4.0).abs() < 1e-9);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn build_csv_escapes_fields_per_rfc4180() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("csv");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        "{ escaped: r.csvRow(['a,b', 'c\"d', 'e\\nf', 'plain']), csv: r.buildCsv(r.aggregate(data, null, null), data) }",
    );
    assert_eq!(out["escaped"], json!("\"a,b\",\"c\"\"d\",\"e\nf\",plain"));
    let csv = out["csv"].as_str().unwrap();
    assert!(csv.starts_with("Provider,Model,Input,Output,Cache Write,Cache Read,Cache Hit %,Total Tokens,Cost USD,Share %,Cost Per Msg USD\n"));
    assert!(csv.contains("Claude,(all),"));
    assert!(csv.contains("Codex,gpt-5,"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn static_cost_report_starts_with_a_token_chart_until_the_script_initializes() {
    let dir = tmpdir("static-token-chart");
    let store = store_of(
        &dir,
        &[line(
            "2026-09-20T10",
            "claude",
            "alpha",
            "claude-sonnet-4",
            "s1",
            1,
        )],
    );
    let st = stats(&store);
    let data = payload(&store, &st, true);
    let path = dir.join("report.html");
    report::write(&st, Some(path.clone()), true, &[], &[], &data).unwrap();
    let html = std::fs::read_to_string(path).unwrap();
    let static_html = &html[..html.find(r#"<script type="application/json""#).unwrap()];

    assert!(static_html.contains(r#"data-k="ch-note">tokens per day, 1 day</span>"#));
    assert!(static_html.contains(r#"data-m="cost" aria-pressed="false">Cost ($)</button>"#));
    assert!(static_html.contains(r#"data-m="tokens" aria-pressed="true">Tokens</button>"#));
    assert!(static_html.contains(r#"<div id="ch-card" class="card""#));
    assert!(!static_html.contains("API-equiv USD per"));
    assert!(static_html.contains("1 session · 1 msg"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn project_sparklines_keep_token_units_when_costs_are_enabled() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("project-sparkline-units");
    let priced = line(
        "2026-09-20T10",
        "claude",
        "alpha",
        "claude-sonnet-4-6",
        "s-priced",
        1,
    );
    let unpriced = line(
        "2026-09-21T10",
        "claude",
        "alpha",
        "mystery-model-x",
        "s-unpriced",
        2,
    );
    let store = store_of(&dir, &[priced.clone(), unpriced.clone()]);
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        "(() => { var a = r.aggregate(data, null, null); return { days: data.days, daily: a.project_daily.alpha }; })()",
    );
    let days = out["days"].as_array().unwrap();
    let tokens = |line: &DayLine| {
        line.input + line.output + line.cache_read + line.cache_write + line.thinking
    };
    assert_eq!(
        out["daily"][days[0].as_str().unwrap()],
        json!(tokens(&priced))
    );
    assert_eq!(
        out["daily"][days[1].as_str().unwrap()],
        json!(tokens(&unpriced))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cost_mode_cards_leave_an_unpriced_current_range_unavailable() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("unpriced-card-units");
    let store = store_of(
        &dir,
        &[
            line(
                "2026-09-20T10",
                "claude",
                "alpha",
                "claude-sonnet-4-6",
                "s-priced",
                1,
            ),
            line(
                "2026-09-21T10",
                "claude",
                "alpha",
                "mystery-model-x",
                "s-unpriced",
                2,
            ),
        ],
    );
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"(() => {
          function tokens(a) { var t = a.total; return t.input + t.output + t.cache_read + t.cache_write + t.thinking; }
          var prev = r.aggregate(data, data.days[0], data.days[0]);
          var cur = r.aggregate(data, data.days[1], data.days[1]);
          var perDay = r.metricValue(true, cur.cost, tokens(cur), cur.active_days);
          var prevPerDay = r.metricValue(true, prev.cost, tokens(prev), prev.active_days);
          var pace = r.metricValue(true, cur.cost, tokens(cur), 1);
          var tokenMode = r.metricValue(false, cur.cost, tokens(cur), 1);
          return {
            curCost: cur.cost, prevCost: prev.cost,
            perDay: r.metricText(true, perDay, cur.partial, false),
            pace: r.metricText(true, pace === null ? null : pace * 30, cur.partial, true),
            delta: r.fmtDelta(perDay, prevPerDay),
            zero: r.metricText(true, r.metricValue(true, 0, tokens(cur), 1), false, false),
            tokenMode: r.metricText(false, tokenMode, false, false),
            expectedTokens: r.fmtTokens(tokens(cur))
          };
        })()"#,
    );
    assert!(out["curCost"].is_null());
    assert!(out["prevCost"].is_number());
    assert_eq!(out["perDay"], json!("—"));
    assert_eq!(out["pace"], json!("—"));
    assert_eq!(out["delta"], json!(""));
    assert_eq!(out["zero"], json!("$0"));
    assert_eq!(out["tokenMode"], out["expectedTokens"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cost_chart_keeps_known_prices_without_fabricating_unpriced_zeroes() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("cost-chart-coverage");
    let store = store_of(
        &dir,
        &[
            line(
                "2026-09-20T10",
                "claude",
                "alpha",
                "claude-sonnet-4-6",
                "s-priced-1",
                1,
            ),
            line(
                "2026-09-21T10",
                "claude",
                "alpha",
                "claude-sonnet-4-6",
                "s-priced-2",
                1,
            ),
            line(
                "2026-09-21T11",
                "claude",
                "alpha",
                "mystery-model-x",
                "s-mixed",
                1,
            ),
            line(
                "2026-09-22T10",
                "claude",
                "alpha",
                "mystery-model-x",
                "s-unpriced",
                1,
            ),
        ],
    );
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"(() => {
          var all = r.aggregate(data, null, null);
          var last = data.days[data.days.length - 1];
          var onlyUnpriced = r.aggregate(data, last, last);
          var mixed = r.chartValues(all, "cost", "model", false, data.days);
          var combined = r.chartValues(all, "cost", "provider", false, data.days);
          var unavailable = r.chartValues(onlyUnpriced, "cost", "model", false, [last]);
          var tokens = r.chartValues(onlyUnpriced, "tokens", "model", false, [last]);
          var zero = r.chartValues({ daily_series: {
            "2026-09-24": { by_provider: { known: { tokens: 42, box: { cost: 0, priced: true, partial: false } } } }
          } }, "cost", "provider", false, ["2026-09-24"]);
          return {
            mixed: { available: mixed.available, partial: mixed.partial, models: Object.keys(mixed.totals).sort() },
            combined: { unpriced: !!combined.unpriced[data.days[1]], known: !!combined.known[data.days[1]] },
            unavailable: {
              available: unavailable.available, models: Object.keys(unavailable.totals).sort(),
              unpriced: !!unavailable.unpriced[last], known: !!unavailable.known[last]
            },
            tokens: { available: tokens.available, models: Object.keys(tokens.totals).sort() },
            zero: { available: zero.available, partial: zero.partial, value: zero.totals.known },
            tips: {
              unavailable: r.chartTip("cost", [], true, false, "$0"),
              blank: r.chartTip("cost", [], false, false, "$0"),
              zero: r.chartTip("cost", [], false, true, "$0"),
              mixedZero: r.chartTip("cost", [], true, true, "$0")
            }
          };
        })()"#,
    );
    assert_eq!(out["mixed"]["available"], json!(true));
    assert_eq!(out["mixed"]["partial"], json!(true));
    assert!(out["mixed"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|model| model == "claude-sonnet-4-6"));
    assert!(!out["mixed"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|model| model == "mystery-model-x"));
    assert_eq!(out["combined"], json!({ "unpriced": true, "known": true }));
    assert_eq!(
        out["unavailable"],
        json!({ "available": false, "models": [], "unpriced": true, "known": false })
    );
    assert_eq!(
        out["tokens"],
        json!({ "available": true, "models": ["mystery-model-x"] })
    );
    assert_eq!(
        out["zero"],
        json!({ "available": true, "partial": false, "value": 0 })
    );
    assert_eq!(
        out["tips"],
        json!({
            "unavailable": "price unavailable",
            "blank": "no activity",
            "zero": "$0",
            "mixedZero": "known prices: $0 · unpriced models excluded"
        })
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grouped_project_cost_requires_priced_token_usage() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("grouped-project-cost");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"(() => {
          var projects = [];
          for (var i = 0; i < 10; i++) {
            projects.push({ tokens: 1000, cost: i + 1, partial: false });
          }
          projects.push({ tokens: 0, messages: 1, cost: 0, partial: false });
          projects.push({ tokens: 6500, cost: null, partial: false });
          return {
            others: r.groupedCost(projects.slice(10)),
            zeroRate: r.groupedCost([
              { tokens: 1, cost: 0, partial: false },
              { tokens: 6500, cost: null, partial: false }
            ]),
            allEmpty: r.groupedCost([
              { tokens: 0, messages: 1, cost: 0, partial: false },
              { tokens: 0, cost: null, partial: false }
            ])
          };
        })()"#,
    );
    assert_eq!(out["others"], json!({ "cost": null, "partial": false }));
    assert_eq!(out["zeroRate"], json!({ "cost": 0, "partial": true }));
    assert_eq!(out["allEmpty"], json!({ "cost": 0, "partial": false }));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cost_chart_scopes_empty_prices_to_each_bucket() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("cost-chart-bucket-price-scope");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"(() => {
          function emptyPrice() {
            return {
              tokens: 0, messages: 1,
              box: { cost: 0, priced: false, partial: false, has_tokens: false, empty_priced: true }
            };
          }
          function unpricedUsage() {
            return {
              tokens: 6500, messages: 1,
              box: { cost: 0, priced: false, partial: true, has_tokens: true, empty_priced: false }
            };
          }
          function day(entry) {
            return {
              tokens: entry.tokens, messages: entry.messages,
              by_provider: { p: entry }, by_project: { project: entry }, by_model: { model: entry }
            };
          }
          function compact(daily, weekly, keys) {
            var a = {
              total: { input: 6500, output: 0, cache_read: 0, cache_write: 0, thinking: 0 },
              daily_series: daily
            };
            return ["provider", "project", "model"].map(function (group) {
              var item = { provider: "p", project: "project", model: "model" }[group];
              var values = r.chartValues(a, "cost", group, weekly, keys);
              return {
                available: values.available, partial: values.partial,
                buckets: keys.map(function (key) {
                  return {
                    cost: Object.prototype.hasOwnProperty.call(values.buckets[key], item)
                      ? values.buckets[key][item] : null,
                    known: !!values.known[key], unpriced: !!values.unpriced[key]
                  };
                })
              };
            });
          }
          var separate = {
            "2026-09-07": day(emptyPrice()),
            "2026-09-14": day(unpricedUsage())
          };
          var sameWeek = {
            "2026-09-21": day(emptyPrice()),
            "2026-09-22": day(unpricedUsage())
          };
          return {
            daily: compact(separate, false, ["2026-09-07", "2026-09-14"]),
            weeklySeparate: compact(separate, true, ["2026-09-07", "2026-09-14"]),
            weeklySame: compact(sameWeek, true, ["2026-09-21"])
          };
        })()"#,
    );
    let separate = json!([
        {
            "available": true,
            "partial": true,
            "buckets": [
                { "cost": 0, "known": true, "unpriced": false },
                { "cost": null, "known": false, "unpriced": true }
            ]
        },
        {
            "available": true,
            "partial": true,
            "buckets": [
                { "cost": 0, "known": true, "unpriced": false },
                { "cost": null, "known": false, "unpriced": true }
            ]
        },
        {
            "available": true,
            "partial": true,
            "buckets": [
                { "cost": 0, "known": true, "unpriced": false },
                { "cost": null, "known": false, "unpriced": true }
            ]
        }
    ]);
    assert_eq!(out["daily"], separate);
    assert_eq!(out["weeklySeparate"], separate);
    assert_eq!(
        out["weeklySame"],
        json!([
            {
                "available": false,
                "partial": false,
                "buckets": [{ "cost": null, "known": false, "unpriced": true }]
            },
            {
                "available": false,
                "partial": false,
                "buckets": [{ "cost": null, "known": false, "unpriced": true }]
            },
            {
                "available": false,
                "partial": false,
                "buckets": [{ "cost": null, "known": false, "unpriced": true }]
            }
        ])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn theme_toggle_inverts_the_effective_system_theme_on_its_first_click() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("theme-first-click");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"(() => {
          function root() {
            var classes = {};
            return {
              classes: classes,
              classList: {
                contains: function (name) { return !!classes[name]; },
                toggle: function (name, on) { if (on) classes[name] = true; else delete classes[name]; }
              }
            };
          }
          function names(d) { return Object.keys(d.classes).sort(); }
          var light = root();
          r.toggleTheme(light, true);
          var lightFirst = names(light);
          r.toggleTheme(light, true);
          var lightSecond = names(light);
          var dark = root();
          r.toggleTheme(dark, false);
          return { lightFirst: lightFirst, lightSecond: lightSecond, darkFirst: names(dark) };
        })()"#,
    );
    assert_eq!(out["lightFirst"], json!(["dark"]));
    assert_eq!(out["lightSecond"], json!(["light"]));
    assert_eq!(out["darkFirst"], json!(["light"]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_microcopy_uses_singular_count_labels() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("report-microcopy");
    let store = store_of(&dir, &history());
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"({
          oneSession: r.countLabel(1, "session", "sessions"),
          manySessions: r.countLabel(2, "session", "sessions"),
          oneMsg: r.countLabel(1, "msg", "msgs"),
          days: r.chartNote("tokens", false, 1, false),
          weeks: r.chartNote("tokens", true, 2, false),
          partialCost: r.chartNote("cost", false, 2, true)
        })"#,
    );
    assert_eq!(out["oneSession"], json!("session"));
    assert_eq!(out["manySessions"], json!("sessions"));
    assert_eq!(out["oneMsg"], json!("msg"));
    assert_eq!(out["days"], json!("tokens per day, 1 day"));
    assert_eq!(out["weeks"], json!("tokens per week, 2 weeks"));
    assert_eq!(
        out["partialCost"],
        json!("API-equiv USD per day, 2 days, partial — unpriced models excluded")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zero_token_prices_do_not_mask_unpriced_usage_but_valid_zero_costs_remain() {
    if !node_or_skip() {
        return;
    }
    let dir = tmpdir("zero-token-price-coverage");
    let mut priced_empty = line(
        "2026-09-20T10",
        "claude",
        "alpha",
        "claude-sonnet-4-6",
        "s-priced-empty",
        0,
    );
    priced_empty.messages = 1;
    let unpriced = line(
        "2026-09-20T10",
        "claude",
        "alpha",
        "mystery-model-x",
        "s-unpriced",
        2,
    );
    let store = store_of(&dir, &[priced_empty, unpriced]);
    let data = payload(&store, &stats(&store), true);
    let out = run_node(
        &dir,
        &data,
        r#"(() => {
          var a = r.aggregate(data, null, null);
          var day = data.days[0];
          var chart = r.chartValues(a, "cost", "provider", false, [day]);
          var modelChart = r.chartValues(a, "cost", "model", false, [day]);
          var pricedModel = data.models.map(function (m) { return m.name; }).indexOf("claude-sonnet-4-6");
          var emptyData = Object.assign({}, data, {
            rows: data.rows.filter(function (row) { return row[4] === pricedModel; })
          });
          var empty = r.aggregate(emptyData, null, null);
          var emptyChart = r.chartValues(empty, "cost", "provider", false, [day]);
          var csv = r.buildCsv(a, data).trim().split("\n").slice(1).map(function (line) {
            var cells = line.split(",");
            return { model: cells[1], cost: cells[8] };
          }).sort(function (a, b) { return a.model < b.model ? -1 : a.model > b.model ? 1 : 0; });
          return {
            total: { cost: a.cost, partial: a.partial },
            provider: a.provider_costs.claude,
            project: a.project_costs.alpha,
            pricedModel: a.provider_models.claude.filter(function (entry) {
              return entry[0] === "claude-sonnet-4-6";
            })[0][2],
            csv: csv,
            chart: {
              available: chart.available, partial: chart.partial,
              known: !!chart.known[day], unpriced: !!chart.unpriced[day]
            },
            modelChart: {
              available: modelChart.available, partial: modelChart.partial,
              known: !!modelChart.known[day], unpriced: !!modelChart.unpriced[day]
            },
            emptyOnly: {
              cost: empty.cost, partial: empty.partial,
              available: emptyChart.available, known: !!emptyChart.known[day]
            }
          };
        })()"#,
    );
    assert_eq!(out["total"], json!({ "cost": null, "partial": false }));
    assert_eq!(out["provider"], json!({ "cost": null, "partial": false }));
    assert_eq!(out["project"], json!({ "cost": null, "partial": false }));
    assert_eq!(out["pricedModel"], json!({ "cost": 0, "partial": false }));
    assert_eq!(
        out["csv"],
        json!([
            { "model": "(all)", "cost": "" },
            { "model": "claude-sonnet-4-6", "cost": "0.0000" },
            { "model": "mystery-model-x", "cost": "" }
        ])
    );
    assert_eq!(
        out["chart"],
        json!({ "available": false, "partial": false, "known": false, "unpriced": true })
    );
    assert_eq!(
        out["modelChart"],
        json!({ "available": false, "partial": false, "known": false, "unpriced": true })
    );
    assert_eq!(
        out["emptyOnly"],
        json!({ "cost": 0, "partial": false, "available": true, "known": true })
    );

    let dir2 = tmpdir("positive-free-price");
    let store2 = store_of(
        &dir2,
        &[line(
            "2026-09-20T10",
            "claude",
            "alpha",
            "claude-sonnet-4-6",
            "s-free",
            1,
        )],
    );
    let data2 = payload(&store2, &stats(&store2), true);
    let free = run_node(
        &dir2,
        &data2,
        r#"(() => {
          var freeData = Object.assign({}, data, {
            rows: data.rows.map(function (row) { var copy = row.slice(); copy[13] = 0; return copy; })
          });
          var a = r.aggregate(freeData, null, null);
          return { cost: a.cost, partial: a.partial };
        })()"#,
    );
    assert_eq!(free, json!({ "cost": 0, "partial": false }));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}
