//! Status > Traffic Graphs, and the traffic panel on the dashboard. The page
//! carries a table of figures; app.js draws the charts from /status/traffic/data.

use super::ui::*;
use super::*;
use crate::traffic::{Pt, RANGES};
use axum::Extension;
use axum::extract::Query;
use maud::{Markup, html};

pub fn fmt_bps(b: f64) -> String {
    let (v, u) = match b {
        b if b >= 1e9 => (b / 1e9, "Gbit/s"),
        b if b >= 1e6 => (b / 1e6, "Mbit/s"),
        b if b >= 1e3 => (b / 1e3, "kbit/s"),
        b => (b, "bit/s"),
    };
    if v >= 100.0 || u == "bit/s" { format!("{v:.0} {u}") } else { format!("{v:.1} {u}") }
}

/// (current, average, peak) of received and sent.
fn stats(p: &[Pt]) -> [(f64, f64, f64); 2] {
    let f = |sel: fn(&Pt) -> f64| {
        let cur = p.last().map(sel).unwrap_or(0.0);
        let avg = if p.is_empty() { 0.0 } else { p.iter().map(sel).sum::<f64>() / p.len() as f64 };
        let peak = p.iter().map(sel).fold(0.0, f64::max);
        (cur, avg, peak)
    };
    [f(|x| x.1), f(|x| x.2)]
}

/// Span of the dashboard's compact charts (range "live", a point each second), in
/// seconds: short enough that each point visibly moves the line.
pub const COMPACT_WINDOW: u64 = 300;

/// A chart (drawn by app.js) with its figures as a table. A compact chart shows
/// only the last `COMPACT_WINDOW` seconds; app.js redraws both every 5 seconds.
pub fn chart(st: &S, dev: &str, label: &str, range: &str, compact: bool) -> Markup {
    let mut pts = st.traffic.lock().unwrap().points(dev, range);
    let window = compact.then_some(COMPACT_WINDOW);
    if let (Some(w), Some(last)) = (window, pts.last().map(|p| p.0)) {
        pts.retain(|p| p.0 + w >= last);
    }
    let [rx, tx] = stats(&pts);
    html! {
        div.traffic {
            div.traffic-chart data-dev=(dev) data-range=(range) data-compact=[compact.then_some("1")] data-window=[window] aria-label={ "Traffic on " (label) } {}
            table.table.traffic-figures.no-stack data-nosort {
                thead { tr { th {} th { "Now" } th { "Average" } th { "Peak" } } }
                tbody {
                    tr { th { span.key.key-in {} "In" } td { (fmt_bps(rx.0)) } td { (fmt_bps(rx.1)) } td { (fmt_bps(rx.2)) } }
                    tr { th { span.key.key-out {} "Out" } td { (fmt_bps(tx.0)) } td { (fmt_bps(tx.1)) } td { (fmt_bps(tx.2)) } }
                }
            }
        }
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>, Query(q): Query<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let range = q.get("range").map(String::as_str).filter(|r| RANGES.iter().any(|x| x.0 == *r)).unwrap_or("hour").to_string();
    let body = html! {
        (tabs(&[("Last hour", "/status/traffic?range=hour"), ("Last day", "/status/traffic?range=day"), ("Last 30 days", "/status/traffic?range=month")], &format!("/status/traffic?range={range}")))
        p.help { "In: traffic the firewall receives on the interface. Out: traffic it sends. Average and peak are over the period shown. The last hour updates every 5 seconds." }
        @for i in c.interfaces.iter().filter(|i| i.enabled) {
            (panel(&format!("{} ({})", i.label(), i.device), chart(&st, &i.device, &i.label(), &range, false)))
        }
    };
    html(page(&ctx, &["Status", "Traffic Graphs"], body))
}

pub async fn data(State(st): State<S>, Query(q): Query<F>) -> Response {
    let dev = q.get("dev").cloned().unwrap_or_default();
    let range = q.get("range").cloned().unwrap_or_default();
    let Some((_, step, _)) = RANGES.iter().find(|r| r.0 == range) else {
        return (StatusCode::BAD_REQUEST, "unknown range").into_response();
    };
    let pts = st.traffic.lock().unwrap().points(&dev, &range);
    let body = serde_json::json!({ "step": step, "points": pts.iter().map(|p| [p.0 as f64, p.1.round(), p.2.round()]).collect::<Vec<_>>() });
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body.to_string()).into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn rates() {
        assert_eq!(super::fmt_bps(950.0), "950 bit/s");
        assert_eq!(super::fmt_bps(12_340_000.0), "12.3 Mbit/s");
        assert_eq!(super::fmt_bps(940_000_000.0), "940 Mbit/s");
    }
}
