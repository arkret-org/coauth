/// Format a relative time string from a datetime string.
pub fn format_last_active(datetime: &str) -> String {
    if let Ok(dt) = datetime.parse::<arkret_canonical::Timestamp>() {
        let now = arkret_canonical::Timestamp::now();
        let duration = now.duration_since(dt);

        if duration.as_mins() < 3 {
            return crate::translations::t("ui-active-now");
        }
        if duration.as_hours() < 1 {
            let mins = duration.as_mins();
            return crate::translations::t_count("ui-minutes-ago", mins as u64);
        }
        if duration.as_hours() < 24 {
            let hours = duration.as_hours();
            return crate::translations::t_count("ui-hours-ago", hours as u64);
        }
        if (duration.as_hours() / 24) < 90 {
            let days = (duration.as_hours() / 24);
            return crate::translations::t_count("ui-days-ago", days as u64);
        }
        return crate::translations::t("ui-inactive-90-days");
    }
    datetime.to_owned()
}

/// Format a datetime string to a readable date.
pub fn format_date(datetime: &str) -> String {
    if let Ok(dt) = datetime.parse::<arkret_canonical::Timestamp>() {
        return dt
            .utc_datetime()
            .strftime(&crate::translations::t("ui-date-format"))
            .to_string();
    }
    datetime.to_owned()
}
