// Shared formatting utilities for alert channels

use crate::monitor::detector::ChangeSeverity;

/// Shared severity-to-color mapping for alert channels.
pub fn severity_color(severity: &ChangeSeverity) -> &'static str {
    match severity {
        ChangeSeverity::Critical => "#dc3545",
        ChangeSeverity::High => "#fd7e14",
        ChangeSeverity::Medium => "#ffc107",
        ChangeSeverity::Low => "#0dcaf0",
        ChangeSeverity::Info => "#6c757d",
    }
}

/// Colour of a resolved notification (green, as Alertmanager's Slack and
/// Teams templates use for `status: resolved`).
pub const RESOLVED_COLOR: &str = "#28a745";

/// Slack icon of a resolved notification.
pub const RESOLVED_EMOJI: &str = ":white_check_mark:";

/// The heading label of an alert: `RESOLVED` for a cleared condition, the
/// severity otherwise.
pub fn status_label(alert: &crate::monitor::alerts::Alert) -> String {
    if alert.is_resolved() {
        "RESOLVED".to_string()
    } else {
        alert.severity.to_string().to_uppercase()
    }
}

/// Human phrase for a certificate's remaining lifetime, e.g. "expires in 3
/// days", "expires today" or "expired 2 days ago" (negative means expired).
pub fn expiry_phrase(days_remaining: i64) -> String {
    let plural = |days: i64| if days == 1 { "day" } else { "days" };
    match days_remaining {
        ..0 => format!(
            "expired {} {} ago",
            -days_remaining,
            plural(-days_remaining)
        ),
        0 => "expires today".to_string(),
        _ => format!("expires in {days_remaining} {}", plural(days_remaining)),
    }
}

/// HTML-escape a string for safe interpolation into email alert bodies.
///
/// Certificate-derived values (issuer/subject DNs, SANs, serials) and scan
/// error/validation strings are attacker-influenced: a monitored server can
/// present a certificate whose fields contain markup. Without escaping, those
/// values would inject arbitrary HTML into the operator's inbox.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape Slack's control characters (`&`, `<`, `>`) in text taken from a
/// scan. Slack parses `<...>` as links and mentions (`<!channel>`,
/// `<https://x|label>`) and requires the three characters to be sent as
/// HTML entities when they are not meant as markup (Slack "Formatting text
/// for app surfaces", escaping text); a monitored server controls its
/// certificate's issuer, names and the errors it causes.
pub fn escape_slack(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Escape text taken from a scan for a Teams MessageCard section with
/// `"markdown": true`. Teams renders a Markdown subset there (emphasis,
/// headings, lists, `[label](url)` links) and also accepts HTML tags, so a
/// monitored server could put a phishing link or formatting in its
/// certificate's issuer. Markdown punctuation is backslash-escaped
/// (CommonMark §2.4 backslash escapes) and `&`, `<` and `>` are sent as HTML
/// entities so no tag or entity from the scan is interpreted.
pub fn escape_teams_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '~' | '[' | ']' | '(' | ')' | '#' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Shared severity-to-emoji mapping for messaging channels.
pub fn severity_emoji(severity: &ChangeSeverity) -> &'static str {
    match severity {
        ChangeSeverity::Critical => ":rotating_light:",
        ChangeSeverity::High => ":warning:",
        ChangeSeverity::Medium => ":large_orange_diamond:",
        ChangeSeverity::Low => ":information_source:",
        ChangeSeverity::Info => ":white_check_mark:",
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{
        escape_html, escape_slack, escape_teams_markdown, expiry_phrase, severity_color,
        severity_emoji,
    };
    use crate::monitor::detector::ChangeSeverity;

    #[test]
    fn severity_formats_are_stable_for_every_level() {
        let cases = [
            (ChangeSeverity::Critical, "#dc3545", ":rotating_light:"),
            (ChangeSeverity::High, "#fd7e14", ":warning:"),
            (ChangeSeverity::Medium, "#ffc107", ":large_orange_diamond:"),
            (ChangeSeverity::Low, "#0dcaf0", ":information_source:"),
            (ChangeSeverity::Info, "#6c757d", ":white_check_mark:"),
        ];

        for (severity, color, emoji) in cases {
            assert_eq!(severity_color(&severity), color);
            assert_eq!(severity_emoji(&severity), emoji);
        }
    }

    #[test]
    fn expiry_phrase_reads_correctly_before_on_and_after_expiry() {
        assert_eq!(expiry_phrase(3), "expires in 3 days");
        assert_eq!(expiry_phrase(1), "expires in 1 day");
        assert_eq!(expiry_phrase(0), "expires today");
        assert_eq!(expiry_phrase(-1), "expired 1 day ago");
        assert_eq!(expiry_phrase(-4), "expired 4 days ago");
    }

    #[test]
    fn escape_slack_encodes_only_control_characters() {
        assert_eq!(
            escape_slack("<!channel> & <https://x|y> 'ok\""),
            "&lt;!channel&gt; &amp; &lt;https://x|y&gt; 'ok\""
        );
    }

    #[test]
    fn escape_teams_markdown_neutralises_links_emphasis_and_tags() {
        assert_eq!(
            escape_teams_markdown("[renew now](https://evil) **bold** <b>R&D</b> a\\b"),
            "\\[renew now\\]\\(https://evil\\) \\*\\*bold\\*\\* &lt;b&gt;R&amp;D&lt;/b&gt; a\\\\b"
        );
        assert_eq!(
            escape_teams_markdown("`x` _y_ ~z~ # h | t"),
            "\\`x\\` \\_y\\_ \\~z\\~ \\# h \\| t"
        );
        assert_eq!(
            escape_teams_markdown("example.com 2030-01-01"),
            "example.com 2030-01-01"
        );
    }

    #[test]
    fn escape_html_encodes_markup_without_changing_other_text() {
        assert_eq!(escape_html("<&>\"' café"), "&lt;&amp;&gt;&quot;&#x27; café");
        assert_eq!(escape_html("plain text"), "plain text");
    }
}
