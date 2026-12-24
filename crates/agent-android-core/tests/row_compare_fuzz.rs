//! Random screen pairs against the rule of the row comparison: only what is known to change by
//! itself (seconds, viewers, clocks, trailing dots, stock counts) leaves a ref good, besides text
//! typed into the focused field. Everything else is `STALE_REF`.
//!
//! The test run keeps to texts that hold a sum, where every other change has to be refused. With
//! `ROW_FUZZ_OUT=<file>` it judges nothing and writes one verdict per line for texts of every kind,
//! to be compared with the same run of another build. `ROW_FUZZ_CASES` sets how many.

use std::fmt::Write as _;
use std::sync::Arc;

use agent_android_core::{AndroidAction, AndroidClient, MockAndroidBackend, ObserveOptions};
use serde_json::json;
use tempfile::TempDir;
use tokio::task::JoinSet;

const APP: &str = "com.example.shop";

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len() as u64) as usize]
    }
}

/// `#` is a digit 1 to 9, `0` and everything else stands for itself.
fn fill(rng: &mut Rng, pattern: &str) -> String {
    pattern
        .chars()
        .map(|c| match c {
            '#' => char::from(b'1' + rng.below(9) as u8),
            c => c,
        })
        .collect()
}

const SUMS: &[&str] = &[
    "₩#,000",
    "₩##,000",
    "#,000원",
    "#만 #천원",
    "#억 #,000만원",
    "# 000 €",
    "#\u{a0}500 ₽",
    "Rp#00.000",
    "CHF #00",
    "$#.50",
    "-$#00",
    "$#K",
    "¥##",
    "##元",
    "#,000円",
    "#万#000円",
    "#.000.000 VND",
    "USD ##",
    "#00.000đ",
];

const OTHERS: &[&str] = &[
    // Accounts, quantities and dates.
    "110-###-######",
    "····####",
    "user####",
    "x #",
    "#개",
    "#명",
    "#인분",
    "×#",
    "# pcs",
    "#個",
    "#件",
    "#/#",
    "2026-0#-1#",
    "#월 #일",
    "Dec #",
    "#月#日",
    // Names and words.
    "Kim",
    "Park",
    "김민수",
    "이영희",
    "王伟",
    "李娜",
    "田中",
    "佐藤",
    "Total",
    "Fee",
    "합계",
    "수수료",
    "合计",
    "送料",
    "手续费",
    "잔액",
    "Balance",
    // What only looks as if it changed by itself.
    "#0초 광고",
    "#초 영상",
    "¥##秒杀",
    "##秒杀",
    "#명 관람권",
    "#명 관람",
    "#개 남성용",
    "9#s",
    "#人在看护服务",
    "#人观看套餐",
    "조회 #회권",
    "# viewing slots",
    "시청자 #0,000원",
    "# seconds video",
    "# left shoes",
    "#명 접속권",
    "#명 보고서",
    "# viewers plan",
    "Hits: 8#s",
];

const TICKS: &[&str] = &[
    "#s",
    "#분 #초",
    "##초",
    "##秒",
    "#:##",
    "# min ago",
    "#분 전",
    "#명 시청 중",
    "#명이 보고 있어요",
    "##人在看",
    "#名が視聴中",
    "# watching",
    "# viewers",
    "조회수 #,###회",
    "#개 남음",
    "# left",
    "残り#分",
];

const NAMES: &[&str] = &[
    "Accept", "Send", "Pay", "Delete", "Open", "확인", "송금", "Continue", "Next",
];

const TYPED: &[&str] = &[
    "Message",
    "lunch",
    "see you at #",
    "#0000",
    "₩#0,000",
    "Kim",
    "Lee",
];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Sum,
    Other,
    Tick,
}

#[derive(Clone)]
struct Part {
    kind: Kind,
    pattern: &'static str,
    said: String,
}

impl Part {
    fn is_stock(&self) -> bool {
        matches!(self.pattern, "#개 남음" | "# left")
    }
}

#[derive(Clone)]
struct Text {
    parts: Vec<Part>,
    joint: &'static str,
}

#[derive(Clone)]
struct Line {
    texts: Vec<Text>,
    field: Option<(String, bool)>,
}

fn part(rng: &mut Rng, kind: Kind) -> Part {
    let pattern = *rng.pick(match kind {
        Kind::Sum => SUMS,
        Kind::Other => OTHERS,
        Kind::Tick => TICKS,
    });
    Part {
        kind,
        pattern,
        said: fill(rng, pattern),
    }
}

fn any_part(rng: &mut Rng) -> Part {
    let kind = *rng.pick(&[Kind::Sum, Kind::Other, Kind::Other, Kind::Tick]);
    part(rng, kind)
}

fn a_text(rng: &mut Rng, sums_only: bool) -> Text {
    let mut parts: Vec<Part> = (0..=rng.below(2)).map(|_| any_part(rng)).collect();
    if sums_only && !parts.iter().any(|p| p.kind == Kind::Sum) {
        let at = rng.below(parts.len() as u64 + 1) as usize;
        parts.insert(at, part(rng, Kind::Sum));
    }
    // Two numbers written together would read as one.
    let joint = *rng.pick(&[" · ", " · ", " ", ": ", " - "]);
    Text { parts, joint }
}

fn a_line(rng: &mut Rng, sums_only: bool) -> Line {
    Line {
        texts: (0..=rng.below(2)).map(|_| a_text(rng, sums_only)).collect(),
        field: (rng.below(4) == 0).then(|| {
            let said = rng.pick(TYPED);
            (fill(rng, said), rng.below(2) == 0)
        }),
    }
}

impl Line {
    /// What the line says once everything that ticks is left out, trailing dots too.
    fn steady(&self) -> Vec<Vec<&str>> {
        fn lasting(text: &Text) -> Vec<&str> {
            let parts = text.parts.iter().filter(|p| p.kind != Kind::Tick);
            parts.map(|p| p.said.trim_end_matches('.')).collect()
        }
        self.texts.iter().map(lasting).collect()
    }
}

impl Text {
    fn said(&self) -> String {
        let said: Vec<&str> = self.parts.iter().map(|p| p.said.as_str()).collect();
        said.join(self.joint)
    }
}

fn node(class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    format!(
        r#"<node class="android.widget.{class}" package="{APP}" enabled="true" {attrs} bounds="[{x1},{y1}][{x2},{y2}]" />"#
    )
}

fn screen(lines: &[Line], name: &str, in_list: bool) -> String {
    let mut nodes = String::new();
    for (line, y) in lines.iter().zip([300, 900]) {
        for (i, text) in line.texts.iter().enumerate() {
            let x = 40 + i as i32 * 170;
            let said = text.said();
            nodes += &node(
                "TextView",
                &format!(r#"text="{said}""#),
                [x, y, x + 160, y + 100],
            );
        }
        if let Some((typed, focused)) = &line.field {
            nodes += &node(
                "EditText",
                &format!(r#"text="{typed}" clickable="true" focused="{focused}""#),
                [560, y, 750, y + 100],
            );
        }
        nodes += &node(
            "Button",
            &format!(r#"text="{name}" clickable="true""#),
            [760, y, 1040, y + 100],
        );
    }
    if in_list {
        nodes = format!(
            r#"<node class="androidx.recyclerview.widget.RecyclerView" package="{APP}" enabled="true" scrollable="true" bounds="[0,200][1080,2000]">{nodes}</node>"#
        );
    }
    format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#)
}

/// Changes the lines, and says what was done.
fn change(rng: &mut Rng, lines: &mut [Line], sums_only: bool) -> &'static str {
    let l = rng.below(lines.len() as u64) as usize;
    let t = rng.below(lines[l].texts.len() as u64) as usize;
    let p = rng.below(lines[l].texts[t].parts.len() as u64) as usize;
    match rng.below(12) {
        0..=2 => {
            let part = &mut lines[l].texts[t].parts[p];
            let said = fill(rng, part.pattern);
            if said == part.said {
                return "nothing";
            }
            part.said = said;
            if part.kind == Kind::Tick {
                "tick"
            } else {
                "value"
            }
        }
        3 => {
            let added = if rng.below(4) == 0 {
                part(rng, Kind::Sum)
            } else {
                part(rng, Kind::Other)
            };
            lines[l].texts[t].parts.push(added);
            "appended"
        }
        4 => {
            let text = &mut lines[l].texts[t];
            let tick = text.parts[p].kind == Kind::Tick;
            let sum = text.parts[p].kind == Kind::Sum;
            let sums = text.parts.iter().filter(|p| p.kind == Kind::Sum).count();
            if text.parts.len() == 1 || tick || (sums_only && sum && sums == 1) {
                return "nothing";
            }
            text.parts.remove(p);
            "removed"
        }
        5 => {
            let parts = &mut lines[l].texts[t].parts;
            let q = (p + 1) % parts.len();
            let moved = parts[p].kind != Kind::Tick
                && parts[q].kind != Kind::Tick
                && parts[p].said != parts[q].said;
            if !moved {
                return "nothing";
            }
            parts.swap(p, q);
            "traded places in a text"
        }
        6 => {
            let added = a_text(rng, true);
            if lines[l].texts.len() > 2 {
                return "nothing";
            }
            lines[l].texts.push(added);
            "text added"
        }
        7 => {
            if lines.len() < 2 {
                lines[0] = a_line(rng, sums_only);
                return "another entry";
            }
            let field = |line: &Line| line.field.as_ref().map(|f| f.0.clone());
            if lines[0].steady() == lines[1].steady() && field(&lines[0]) == field(&lines[1]) {
                return "nothing";
            }
            lines.swap(0, 1);
            "entries traded places"
        }
        8 => {
            if lines[l].texts.len() < 2 {
                return "nothing";
            }
            lines[l].texts.remove(t);
            "text removed"
        }
        9 => {
            // Dots at the end of a text come and go.
            let part = lines[l].texts[t].parts.last_mut().expect("a part");
            part.said += "..";
            "tick"
        }
        kind => {
            let Some((typed, focused)) = &mut lines[l].field else {
                return "nothing";
            };
            let said = rng.pick(TYPED);
            let said = fill(rng, said);
            if said == *typed {
                return "nothing";
            }
            *typed = said;
            *focused = kind == 10;
            if kind == 10 {
                "typed"
            } else {
                "unfocused field"
            }
        }
    }
}

/// Look at `before`, tap the `nth` button by its ref once the screen reads `after`.
async fn verdict(before: String, after: String, name: &'static str, nth: usize) -> String {
    let backend = Arc::new(MockAndroidBackend::new());
    backend.state.lock().unwrap().foreground_package = APP.into();
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some("ROW-FUZZ".into()),
        true,
        false,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    backend.state.lock().unwrap().custom_ax_xml = Some(before);
    let options = ObserveOptions {
        elements_mode: Some("ax".into()),
        ..Default::default()
    };
    let observed = client.observe(&options).await.unwrap().0;
    let element = observed["elements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["label"] == name)
        .nth(nth)
        .map(|e| e["ref"].clone())
        .expect("the button");
    backend.state.lock().unwrap().custom_ax_xml = Some(after);
    let action: AndroidAction = serde_json::from_value(json!({
        "action": "tap", "ref": element, "display_id": 0, "confirm_risky": true,
    }))
    .unwrap();
    match client.act(&action).await {
        Ok(_) => "pressed".into(),
        Err(e) => e.code().into(),
    }
}

/// One screen pair and the change between the two.
struct Case {
    case: u64,
    name: &'static str,
    in_list: bool,
    nth: usize,
    done: &'static str,
    before: Vec<Line>,
    after: Vec<Line>,
}

impl Case {
    fn draw(case: u64, sums_only: bool) -> Option<Self> {
        let mut rng = Rng(case.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let rng = &mut rng;
        let name = *rng.pick(NAMES);
        let in_list = rng.below(2) == 0;
        let entries = 1 + usize::from(rng.below(3) == 0);
        let before: Vec<Line> = (0..entries).map(|_| a_line(rng, sums_only)).collect();
        let nth = rng.below(entries as u64) as usize;
        let mut after = before.clone();
        let done = change(rng, &mut after, sums_only);
        if done == "nothing" {
            return None;
        }
        (screen(&before, name, in_list) != screen(&after, name, in_list)).then_some(Self {
            case,
            name,
            in_list,
            nth,
            done,
            before,
            after,
        })
    }

    /// The case's number, what happened, and whether that is what the rule asks.
    async fn run(self) -> (u64, String, bool) {
        let Self {
            case,
            name,
            in_list,
            nth,
            done,
            before,
            after,
        } = self;
        let entries = before.len();
        let (old, new) = (
            screen(&before, name, in_list),
            screen(&after, name, in_list),
        );
        let got = verdict(old, new, name, nth).await;
        let said = |lines: &[Line]| {
            let lines: Vec<String> = lines
                .iter()
                .map(|line| {
                    let texts: Vec<String> = line.texts.iter().map(Text::said).collect();
                    format!("{texts:?} {:?}", line.field)
                })
                .collect();
            lines.join(" + ")
        };
        let told = format!(
            "{got}\t{done}\t{name}\tlist={in_list}\tnth={nth}\t{}\t=>\t{}",
            said(&before),
            said(&after)
        );
        let (was, is) = (&before[nth], &after[nth]);
        let typed = was.field.as_ref().map(|f| &f.0) != is.field.as_ref().map(|f| &f.0);
        let right =
            if was.steady() != is.steady() || typed && is.field.as_ref().is_some_and(|f| !f.1) {
                got == "STALE_REF"
            } else if done == "tick" && entries == 1 {
                // Stock counts down outside lists only, and words run together are not told apart.
                let spaced = was
                    .texts
                    .iter()
                    .any(|t| t.joint == " " && t.parts.len() > 1);
                let stock = in_list && was.texts.iter().any(|t| t.parts.iter().any(Part::is_stock));
                got == "pressed" || spaced || stock
            } else {
                true
            };
        (case, told, right)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_what_changes_by_itself_leaves_a_ref_good() {
    let out = std::env::var("ROW_FUZZ_OUT").ok();
    let cases: u64 = std::env::var("ROW_FUZZ_CASES")
        .ok()
        .map_or(600, |n| n.parse().expect("ROW_FUZZ_CASES"));
    let sums_only = out.is_none();
    let mut running = JoinSet::new();
    let mut done_cases = Vec::new();
    for case in 1..=cases {
        if let Some(case) = Case::draw(case, sums_only) {
            running.spawn(case.run());
        }
        while running.len() >= 32 {
            done_cases.push(running.join_next().await.unwrap().unwrap());
        }
    }
    while let Some(case) = running.join_next().await {
        done_cases.push(case.unwrap());
    }
    done_cases.sort_unstable_by_key(|(case, ..)| *case);
    match out {
        Some(path) => {
            let mut report = String::new();
            for (case, told, _) in &done_cases {
                writeln!(report, "{case}\t{told}").unwrap();
            }
            std::fs::write(path, report).unwrap();
        }
        None => {
            let wrong: Vec<_> = done_cases
                .iter()
                .filter(|(_, _, right)| !right)
                .map(|(case, told, _)| format!("case {case}: {told}"))
                .collect();
            assert!(
                wrong.is_empty(),
                "{} of {cases} broke the rule:\n{}",
                wrong.len(),
                wrong[..wrong.len().min(40)].join("\n")
            );
        }
    }
}
